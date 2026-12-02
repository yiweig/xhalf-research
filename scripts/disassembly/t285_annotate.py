#!/usr/bin/env python3
"""T-285 — annotate the committed complete runtime L1 map with region labels.

Reads  research/captures/l1-map-complete.json  (SHA-256 pinned; never modified)
Writes research/disassembly/T-285-l1-annotation.json  (derived companion)
and prints the labeled tables as Markdown.

The script is offline, deterministic and read-only on every input.  It does not
need the APP slice: every label is a citation to a prior report / Linear finding,
and the two contested byte boundaries can be re-checked with --slice-check.

Reproduce:
    python3 -I scripts/disassembly/t285_annotate.py
    python3 -I scripts/disassembly/t285_annotate.py --check        # verify only
    python3 -I scripts/disassembly/t285_annotate.py --slice-check  # + slice words

Exit codes: 0 = all checks pass; 1 = a self-check failed; 2 = input hash/size
mismatch (fail closed).

Grades (AGENTS.md):
  CONFIRMED  — an exact prior citation (report + addresses/offsets), or a
               mechanically recomputed fact of the committed map itself.
  PROVISIONAL— an inference; carries a falsifiable next check.
  UNKNOWN    — insufficient evidence; explicitly bucketed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

MAP_PATH = os.path.join(REPO, "research", "captures", "l1-map-complete.json")
OUT_PATH = os.path.join(REPO, "research", "disassembly", "T-285-l1-annotation.json")
SLICE_PATH = os.path.join(
    REPO, "firmware", "extracted", "2.00", "main-app_0x8FE3D20-0x9E1C120.bin"
)

MAP_SHA256 = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
MAP_ENTRIES = 1030
MAP_SUM = 0x75339074  # the live fingerprint RES_SUM (F99, 24 rounds)
SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14910464  # 0xE38400

# --------------------------------------------------------------------------
# Decode rules (ARMv7-A short-descriptor, DDI 0406C B3.5.1; bit positions as
# used in T-051/T-161/T-201/T-218/T-258 and the Linux pgtable-2level-hwdef.h
# transcription).  Section: bits[1:0]=0b10, or 0b11 = section with PXN (bit0).
# Page table: bits[1:0]=0b01, base[31:10], domain[8:5], NS[19], PXN[2].
# Section fields: base[31:20], AP[1:0]=[11:10], AP[2]=[15], TEX=[14:12],
# C=[3], B=[2], domain=[8:5], XN=[4], S=[16], nG=[17], NS=[19].
# Large page (L2): base[31:16], XN=[15], TEX=[14:12], nG=[11], S=[10],
# AP[2]=[9], AP[1:0]=[5:4], C=[3], B=[2].

AP_TEXT = {
    0b000: "PL1 RW / PL0 no access",
    0b001: "PL1 RW / PL0 RW",
    0b010: "PL1 RO / PL0 no access",
    0b011: "PL1 RO / PL0 RO",
    0b101: "PL1 RO / PL0 no access",
    0b110: "PL1 RO / PL0 RO",
    0b111: "PL1 RO / PL0 RO",
}


def h(value: int) -> str:
    return "0x%x" % value


def decode_section(word: int) -> dict:
    typ = word & 3
    if typ not in (2, 3):
        raise ValueError("not a section descriptor: 0x%08x" % word)
    return {
        "type": "section" if typ == 2 else "section-pxn",
        "base": word & 0xFFF00000,
        "ap": (word >> 10) & 3,
        "apx": (word >> 15) & 1,
        "ap_bits": (((word >> 15) & 1) << 2) | ((word >> 10) & 3),
        "tex": (word >> 12) & 7,
        "c": (word >> 3) & 1,
        "b": (word >> 2) & 1,
        "domain": (word >> 5) & 0xF,
        "xn": (word >> 4) & 1,
        "s": (word >> 16) & 1,
        "ng": (word >> 17) & 1,
        "ns": (word >> 19) & 1,
        "pxn": (word & 1) if typ == 3 else None,
    }


def decode_table(word: int) -> dict:
    if (word & 3) != 1:
        raise ValueError("not a first-level page-table descriptor: 0x%08x" % word)
    return {
        "type": "page-table",
        "base": word & 0xFFFFFC00,
        "domain": (word >> 5) & 0xF,
        "ns": (word >> 19) & 1,
        "pxn": (word >> 2) & 1,
    }


def decode_l2_large(word: int) -> dict:
    if (word & 3) != 1:
        raise ValueError("not an L2 descriptor: 0x%08x" % word)
    return {
        "type": "large-page",
        "base": word & 0xFFFF0000,
        "xn": (word >> 15) & 1,
        "tex": (word >> 12) & 7,
        "ng": (word >> 11) & 1,
        "s": (word >> 10) & 1,
        "ap_bits": (((word >> 9) & 1) << 2) | ((word >> 4) & 3),
        "c": (word >> 3) & 1,
        "b": (word >> 2) & 1,
    }


# --------------------------------------------------------------------------
# Entry-level spans: every one of the 1030 non-fault entries is covered exactly
# once.  [l1_start, l1_end] inclusive; [va_start, va_end) end-exclusive.

ENTRY_SPANS = [
    {
        "id": "SPAN-MMIO",
        "l1": ["0x100", "0x104"],
        "va": ["0x10000000", "0x10500000"],
        "label": "Peripheral / memory-controller MMIO — 5 x 1 MiB Device sections",
        "category": "mmio",
        "grade": "CONFIRMED",
        "content_grade": "CONFIRMED",
        "evidence": [
            "Finding F99 (Linear XHF-482) + Failure F99 (Linear XHF-483, the CORRECTED decode): "
            "L1[0x100..0x104] = 0x10010417/0x10110417/0x10210417/0x10310417/0x10410417 — valid "
            "0b11 PXN short-descriptor sections, identity PAs 0x10000000..0x10500000.",
            "T-267 §4.2: the DRAMPAR3V op-1 records select a 4 KiB register bank at "
            "0x10000000 | ((halfword & 0x1F) << 12) (32 sub-banks); op-1 register bank = 0x10000000.",
            "T-017 (T017-5): the firmware's own {name,address} table at 0x40B307D0 names "
            "Chip revision ID 0x10000100, GLOB 0x100002FC, CPU 0x10001FFC, CDSP 0x100020FC, "
            "CQ 0x100110FC, DMA 0x100037FC, STORAGE 0x100047FC, USB 0x10005FFC, AUDIO 0x10006FFC, "
            "FRONT 0x100090FC, DISP 0x1000AFFC, FD 0x1000BCFC — all in section 0x100.",
            "T-218 §3/§2.1: 0x10000100 chip-revision byte and 0x10015000 DRAM-size strap.",
            "function-index 0x400017C0 / rea-first-pass: one-time MMIO init writes "
            "0x10402000 and 0x10401400..0x1040141C (section 0x104).",
        ],
        "notes": (
            "Each entry: type=0b11 (section+PXN), base[31:20]=index => identity; TEX=000 C=0 B=1 "
            "S=1 => Shareable Device (Device is architecturally shareable); AP[2:0]=001 => PL1 RW / "
            "PL0 RW; domain 0; NS=0; XN=1 and PXN=1 => not executable at either level; DACR=1 "
            "(client) so the AP field is enforced. Note: Failure F99 states 'PL1 RW, PL0 no access' "
            "for AP=01; the field bits are right but AP[2]=0+AP[1:0]=01 is encoding 0b001 = PL0 RW "
            "(see report §6.2). Only section 0x100 and 0x104 carry cited register anchors; 0x101.."
            "0x103 are mapped but their device identities are UNKNOWN."
        ),
    },
    {
        "id": "SPAN-LOWWIN",
        "l1": ["0x3F0", "0x3F0"],
        "va": ["0x3F000000", "0x3F100000"],
        "label": "Low-window service page — L1[0x3F0] -> L2 at 0x3F006400 (16 x 64 KiB identity large pages)",
        "category": "page-table",
        "grade": "CONFIRMED",
        "content_grade": "CONFIRMED",
        "evidence": [
            "Finding F99: L1[0x3F0] = 0x3F006401 (type 0b01 coarse table, base 0x3F006400, domain 0), "
            "live-dumped in all 24 rounds; the same word the in-image builder writes.",
            "T-051 §2: TTBR0 = 0x3F00404A (table base 0x3F004000); the builder at "
            "0x400010EC..0x40001100 fills 0x3F006400 with 16 x 0x3F005415 and zeroes to 0x3F0067FC; "
            "0x40001124 writes L1[0x3F0] = 0x3F006401.",
            "T-267 §3: the 64 KiB window 0x3F000000..0x3F010000 is the reset stack "
            "(sp = 0x3F010000) and page-table home from the first APP instructions.",
            "T-261 / T-268 §0: L2[0] at VA 0x3F006400 is live-read before every table scan and "
            "required to be (w & 0xFFFF0033) == 0x3F000011, i.e. 0x3F005415.",
        ],
        "notes": (
            "The L1 entry governs the whole 1 MiB VA window. L2[0] (VA 0x3F000000..0x3F00FFFF) is "
            "live-confirmed as 0x3F005415: 64 KiB large page, base 0x3F000000 (identity), XN=0 "
            "(executable), AP[2:0]=001 (PL1 RW / PL0 RW), TEX=101 C=0 B=1 S=1. L2[1..15] "
            "(0x3F010000..0x3F100000) rest on the in-image builder only => PROVISIONAL mapping. "
            "The table itself (0x3F004000) and the L2 (0x3F006400) both lie inside the 64 KiB page "
            "that L2[0] maps, so the map covers its own tables."
        ),
    },
    {
        "id": "SPAN-APP-LOW",
        "l1": ["0x400", "0x40D"],
        "va": ["0x40000000", "0x40E00000"],
        "label": "APP image, first 14 MiB — iCatos/ThreadX partition (identity, RW, executable)",
        "category": "app-image",
        "grade": "CONFIRMED",
        "content_grade": "CONFIRMED",
        "evidence": [
            "T-267/T-216/T-283: the APP slice is 14,910,464 B (0xE38400) with link VA "
            "0x40000000 + file offset; the image is therefore [0x40000000, 0x40E38400).",
            "Finding F99 + T-218 §2.2: every section 0x400..0x7FF decodes identically "
            "(0x<index>15406): identity base, XN=0, AP[2:0]=001, TEX=101 C=0 B=1 S=1.",
            "T-201 §3.5: effective partition mem=124M icatmem=896M sharemem=4M; the iCatos window "
            "is PA 0x40000000..0x78000000 (896 MiB) and the APP lives at its base.",
            "H12 live rounds (T-282/T-283/T-272): payload images placed at 0x40E4EF10 executed on "
            "the ThreadX core — direct live evidence that this identity span is executable.",
        ],
        "notes": (
            "Byte-level content of 0x40000000..0x40E00000 is the APP image (vectors at 0x40000000, "
            "code, rodata, .data such as the partition block 0x40D5DC40). Cacheability is UNKNOWN: "
            "SCTLR.TRE=0 and TEX[2]=1 route the memory type through PRRR/NMRR, which neither held "
            "image programs (T-218 §4). XN is descriptor-level and independent of that."
        ),
    },
    {
        "id": "SPAN-APP-BSS",
        "l1": ["0x40E", "0x40E"],
        "va": ["0x40E00000", "0x40F00000"],
        "label": "APP image tail + runtime data: relocation template, BSS, COLDDATA, VFS, node pools",
        "category": "runtime-data",
        "grade": "CONFIRMED",
        "content_grade": "CONFIRMED",
        "evidence": [
            "Slice end 0x40E38400 (T-267/T-216); section 0x40E decoded live as 0x40e15406 "
            "(T-218 computed 0x40E15406; the live map reproduces it).",
            "Sub-spans below carry the exact citations (T-218-12, T-051, T-216, T-221, T-236, "
            "T-283, T-045, T-054, T-225, T-268).",
        ],
        "notes": (
            "This is the densest annotated entry: the image's last 0x38400 bytes, the 0x674-byte "
            "relocation template, the BSS, the 0x400-byte COLDDATA record, the VFS object, the "
            "k=0/k=1 node pools, and the research-tool staging used by the live rounds."
        ),
    },
    {
        "id": "SPAN-ICATOS-REST",
        "l1": ["0x40F", "0x77F"],
        "va": ["0x40F00000", "0x78000000"],
        "label": "iCatos/ThreadX partition remainder — explicitly unlabeled",
        "category": "partition-remainder",
        "grade": "CONFIRMED",
        "content_grade": "UNKNOWN",
        "evidence": [
            "T-201 §3.5: the iCatos partition is 896 MiB from PA 0x40000000 (0x400..0x77F).",
            "Finding F99: all 881 sections are identity, XN=0, AP[2:0]=001.",
        ],
        "notes": (
            "Bulk bucket, not a guess: the mapping is confirmed, the contents are not. Two cited "
            "objects live in this span (0x40F129A8 drive-2 mount status, T-225; 0x40FD0D50 "
            "USB/PTP dispatcher struct, T-045), so it is used as RAM above the APP's BSS."
        ),
        "falsifiable_check": (
            "A constant-address reference census over this range (the T-216 method) would either "
            "populate the bucket or bound it as unreferenced. Not done here."
        ),
    },
    {
        "id": "SPAN-LINUX-MEM",
        "l1": ["0x780", "0x7FB"],
        "va": ["0x78000000", "0x7FC00000"],
        "label": "Linux 'mem=' window, 124 MiB — identity, PL1 read-only",
        "category": "partition",
        "grade": "CONFIRMED",
        "content_grade": "CONFIRMED",
        "evidence": [
            "T-201 §3.4/§3.5: the statically reached section writer 0x400013B0 is called with "
            "r1=field0 (mem=0x7C=124), r0=field1 (icatmem=0x380=896) and r2=0x1D406, writing "
            "L1[0x400+896 .. +123] = 0x780..0x7FB as (index<<20)|0x1D406.",
            "The live map has exactly that: 124 sections 0x780..0x7FB with 0x<index>1d406 "
            "(AP[2:0]=101, PL1 RO / PL0 no access) — an independent confirmation of T-201's "
            "partition arithmetic from the live table.",
            "T-201 §4: sharemem base 0x7FC00000 follows from mem+icatmem = 1020 MiB.",
        ],
        "notes": (
            "These PAs are the Linux core's RAM (kernel view VA 0xA0000000 -> PA 0x40000000 for the "
            "iCatos window; mem=124M is Linux's own). ThreadX maps it read-only, which is consistent "
            "with not writing another core's memory. What occupies the window is Linux's business "
            "and is UNKNOWN from the held bytes."
        ),
    },
    {
        "id": "SPAN-SHAREMEM",
        "l1": ["0x7FC", "0x7FF"],
        "va": ["0x7FC00000", "0x80000000"],
        "label": "sharemem, 4 MiB — identity, PL1 RW",
        "category": "partition",
        "grade": "CONFIRMED",
        "content_grade": "CONFIRMED",
        "evidence": [
            "T-201 §3.4: the second 0x400013B0 call site (0x40003344) uses field2 (sharemem=4) at "
            "start 0x400+mem+icatmem = 0x7FC with 0x15406 (PL1 RW).",
            "Live map: 0x7FC..0x7FF = 0x<index>15406, exactly 4 entries.",
            "T-201 §4: Linux maps the same PA at VA 0xF1100000 (share_memsize_setup).",
        ],
        "notes": (
            "The 4 MiB shared window between the ThreadX and Linux cores. Which buffers live there "
            "is UNKNOWN (the Linux side's /dev/sharemem interface is described in T-201 §4.4; the "
            "ThreadX consumers were not part of this cross-reference)."
        ),
    },
]

# --------------------------------------------------------------------------
# Sub-entry spans: finer labels inside one entry span.  They need not tile the
# parent; uncovered bytes keep the parent label.  [start, end) end-exclusive.

SUB_SPANS = [
    # inside SPAN-MMIO
    dict(parent="SPAN-MMIO", va=("0x10000000", "0x10100000"),
         label="Peripheral register bank (GLOB/CPU/CDSP/DMA/STORAGE/USB/AUDIO/FRONT/DISP/FD; CQ at 0x100110FC)",
         grade="CONFIRMED",
         evidence="T-017 T017-5 name/address table at 0x40B307D0; T-267 §4.2 op-1 bank; T-218 0x10000100/0x10015000."),
    dict(parent="SPAN-MMIO", va=("0x10100000", "0x10200000"),
         label="Device MMIO section 0x101 — unlabeled",
         grade="UNKNOWN",
         evidence="Mapped as a 0b11 Device section by the live map; no cited register anchor."),
    dict(parent="SPAN-MMIO", va=("0x10200000", "0x10300000"),
         label="Device MMIO section 0x102 — unlabeled",
         grade="UNKNOWN",
         evidence="Mapped as a 0b11 Device section by the live map; no cited register anchor."),
    dict(parent="SPAN-MMIO", va=("0x10300000", "0x10400000"),
         label="Device MMIO section 0x103 — unlabeled",
         grade="UNKNOWN",
         evidence="Mapped as a 0b11 Device section by the live map; no cited register anchor."),
    dict(parent="SPAN-MMIO", va=("0x10400000", "0x10500000"),
         label="Device MMIO section 0x104 — init block 0x10401400..0x1040141C / 0x10402000 (role UNKNOWN)",
         grade="CONFIRMED",
         evidence="function-index 0x400017C0 (one-time MMIO init) and rea-first-pass §3: 0x40001804=0x10402000, writes 0x10401400..0x1040141C."),

    # inside SPAN-LOWWIN
    dict(parent="SPAN-LOWWIN", va=("0x3F000000", "0x3F000080"),
         label="IPC mailbox head overlaid on the resident block (memset + 0x4950432D magic)",
         grade="CONFIRMED",
         evidence="T-267 §3 (measured head is the IPC mailbox); F90."),
    dict(parent="SPAN-LOWWIN", va=("0x3F000080", "0x3F000674"),
         label="Resident DRAMPAR3V / DRAM-parameter + PM library block (0x674-byte copy tail)",
         grade="CONFIRMED",
         evidence="T-267 §1.1/§4; F90; F97/T-274 (88 words of [0x3F000080,0x3F0001E0) byte-equal to [0x40E37C80,0x40E37DE0) after a cold boot)."),
    dict(parent="SPAN-LOWWIN", va=("0x3F000674", "0x3F004000"),
         label="Staging block remainder (host-gated 0x4000-byte memcpy destination; 0x200 header + 0x3E00 payload convention)",
         grade="CONFIRMED",
         evidence="T-051 §2: APP 0x401E1FB0..0x401E1FBC memcpy(0x3F000000, base+0x800, 0x4000); UPD 0x4000F1F0..0x4000F200."),
    dict(parent="SPAN-LOWWIN", va=("0x3F004000", "0x3F006000"),
         label="TTBR0 first-level table — 2048 walked entries x 4 B (16 KiB allocation, upper half unused with TTBCR.N=1)",
         grade="CONFIRMED",
         evidence="T-051 §2 (TTBR0=0x3F00404A); T-268 §2 (scans indices 0..2047 at 0x3F004000..0x3F006000); T-218 §2.1."),
    dict(parent="SPAN-LOWWIN", va=("0x3F006000", "0x3F006400"),
         label="L2 table for VA 0 — 16 x 0x00005615 (PA-0 64 KiB large page); dormant at runtime because L1[0] is 0",
         grade="PROVISIONAL",
         evidence="T-051 §2 builder bytes (0x400010A8..0x400010BC); T-161 T161-C5 (base PA 0, AP=101 PL1 RO). Runtime dormancy: the live map has no L1[0] entry.",
         falsifiable_check="A live read of L1[0] (index 0 at 0x3F004000) returns 0; already true in the committed map. To test the builder path, read the chip-revision byte 0x10000100."),
    dict(parent="SPAN-LOWWIN", va=("0x3F006400", "0x3F006800"),
         label="L2 table for VA 0x3F000000 — 16 x 0x3F005415 identity large pages (L2[0] live-confirmed; L2[1..15] builder-only)",
         grade="CONFIRMED",
         evidence="T-261 R5.2b / T-268 §0 L2[0] pre-check (0x3F005415 read live every round); T-051 §2 builder fill 0x400010EC..0x400010FC."),
    dict(parent="SPAN-LOWWIN", va=("0x3F006800", "0x3F008000"),
         label="Above the two L2 tables — unlabeled (the builder's zero-fill ends at 0x3F0067FC)",
         grade="UNKNOWN",
         evidence="T-051 §2 (remainder zeroed to 0x3F0063FC / 0x3F0067FC); no cited object above 0x3F006800."),
    dict(parent="SPAN-LOWWIN", va=("0x3F008000", "0x3F00D000"),
         label="Unlabeled interior of the service window",
         grade="UNKNOWN",
         evidence="No cited object in the prior art."),
    dict(parent="SPAN-LOWWIN", va=("0x3F00D000", "0x3F00D014"),
         label="Boot handoff block (5 words, written immediately before the stub blx)",
         grade="CONFIRMED",
         evidence="T-051 §2: writers APP 0x401EB37C..0x401EB394, UPD 0x4001233C..0x40012354; readers 0x401ED070/0x400123DC/0x400012C0."),
    dict(parent="SPAN-LOWWIN", va=("0x3F00D014", "0x3F00E2C0"),
         label="Unlabeled interior of the service window",
         grade="UNKNOWN",
         evidence="No cited object in the prior art."),
    dict(parent="SPAN-LOWWIN", va=("0x3F00E2C0", "0x3F00E2D8"),
         label="DRAM-parameter control struct (block reads [0x3F00E2C0+0xC/+0x10]; APP stores +0xC/+0x10/+0x14/+0x18)",
         grade="CONFIRMED",
         evidence="T-267 §4.3 (literals 0x3F0005F8/0x3F000630 = 0x3F00E2C0; APP 0x400490B4..0x40049358)."),
    dict(parent="SPAN-LOWWIN", va=("0x3F00E2D8", "0x3F00F000"),
         label="Unlabeled interior of the service window",
         grade="UNKNOWN",
         evidence="No cited object in the prior art."),
    dict(parent="SPAN-LOWWIN", va=("0x3F00F000", "0x3F010000"),
         label="Banked exception stacks (IRQ/FIQ/ABT/UND) below sp = 0x3F010000",
         grade="CONFIRMED",
         evidence="T-051 §2: APP 0x40000ED4..0x40000EEC, UPD 0x40000354..0x4000038C (sp_irq=sp-0x710 / -0x800 etc.)."),
    dict(parent="SPAN-LOWWIN", va=("0x3F010000", "0x3F100000"),
         label="Remaining 15 x 64 KiB of the 1 MiB window — mapped by the builder, contents UNKNOWN",
         grade="PROVISIONAL",
         evidence="T-051 §2 (16 x 0x3F005415 fill); only L2[0] has been read live.",
         falsifiable_check="Read L2[1..15] at 0x3F006404..0x3F00643C with the validated 0x1027 read; any non-0x3F005415/non-fault word falsifies the builder-only fill."),

    # inside SPAN-APP-LOW
    dict(parent="SPAN-APP-LOW", va=("0x40000000", "0x40000020"),
         label="A32 exception vector table (VBAR = 0x40000000)",
         grade="CONFIRMED",
         evidence="T-017/T-267 §1.1: image byte 0 is the A32 exception vector table; VBAR built at 0x40000F2C/F30."),

    # inside SPAN-APP-BSS
    dict(parent="SPAN-APP-BSS", va=("0x40E00000", "0x40E37C00"),
         label="APP image tail — code/rodata/data (last 0x37C00 bytes of the slice)",
         grade="CONFIRMED",
         evidence="Slice end 0x40E38400; T-218 §5.4; T-267 §1.1."),
    dict(parent="SPAN-APP-BSS", va=("0x40E37C00", "0x40E38400"),
         label="Image tail = DRAMPAR3V relocation template (source of the 0x674 copy to 0x3F000000), wiped after the copy",
         grade="CONFIRMED",
         evidence="T-267 §1.1 (copy [0x40E37C00,0x40E38274) -> [0x3F000000,0x3F000674)); T-218-12 (not in-place code; switch table 0x40E37D70 = 0x3F0001AC arithmetic)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E38400", "0x40E48C60"),
         label="BSS — zero-initialised runtime data (unlabeled interior)",
         grade="UNKNOWN",
         evidence="BSS begins at the image end; the in-image loader zero-fills [0x40E37C00,0x40E68880) (T-267 §1.1, re-derived here), but that path is host-gated (T267-S1n)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E48C60", "0x40E48D54"),
         label="CPU1 fastboot register-restore blob (0xF4 bytes; PRRR/NMRR source)",
         grade="CONFIRMED",
         evidence="T-054 (memcpy(0x40E48C60, device-staging, 0xF4) at 0x400079A0); T-218 §2.4 (0x40007F2C/0x40007F34/0x40007F40 read [0x40E48C60+0xE4/+0xE8])."),
    dict(parent="SPAN-APP-BSS", va=("0x40E48D54", "0x40E4AEB8"),
         label="BSS — unlabeled interior",
         grade="UNKNOWN",
         evidence="No cited object."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4AEB8", "0x40E4AEC8"),
         label="Heap/allocator descriptor (r1=[+8], r2=[+0xC] before the 0x8000-byte allocation call)",
         grade="CONFIRMED",
         evidence="T-045 (allocator wrapper 0x40020D28: ldr r3,=0x40E4AEB8; ldr r1,[r3,#8]; ldr r2,[r3,#0xC]; bl 0x40020C6C); T-168 (init by the RTOS start cluster)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4AEC8", "0x40E4DF02"),
         label="BSS — unlabeled interior (~120 KiB)",
         grade="UNKNOWN",
         evidence="No cited object span; the region is between the allocator descriptor and the COLDDATA record."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4DF02", "0x40E4E302"),
         label="COLDDATA record (0x400 bytes) — persisted calibration/boot record",
         grade="CONFIRMED",
         evidence="T-211/T-213/T-216 §0: REC=[0x40E4DF02,0x40E4E302); fields +0x68 FgBootType, +0x6A FgUsbMode, +0x74 RawSaveMode, +0xC4 language."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E302", "0x40E4E334"),
         label="Record tail / first BSS words (50 bytes) — classification only",
         grade="PROVISIONAL",
         evidence="T-216 §3 census row [0x40E4E2AE,0x40E4E313] (record tail -> first BSS words).",
         falsifiable_check="Resolve which of these words belong to the record by the record's own 0x400 bound; the bound is exact, this row is the census label."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E334", "0x40E4E478"),
         label="SD/MMC driver descriptor (0x40E4E3E0) + neighbours; callback slot 0x40E4E3F4",
         grade="CONFIRMED",
         evidence="T-216 §4.1: +0x10 flag get/set at 0x4004B8B8; +0x14 installer 0x4004B8E0 (caller 0x400BC518); blx consumers 0x4004EFC0/0x4004F948/0x4004FE54; +0x8 name pointer 0x40D6546F 'SD'."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E478", "0x40E4E4A2"),
         label="BSS — unlabeled interior",
         grade="UNKNOWN",
         evidence="No cited object."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E4A2", "0x40E4E5B0"),
         label="Second storage/FAT object cluster; includes the 4 dereferenced context pointer slots 0x40E4E564/E570/E574/E578",
         grade="PROVISIONAL",
         evidence="T-216 §3 census row + §4.3 (slots dereferenced 175/51/35/35 times; writers 0x4004EACC/0x40051EBC/0x4005204C/0x400522D0).",
         falsifiable_check="Resolve the object's fields by following one writer (0x40051EBC) to its structure definition; the pointer-slot fact is already DIRECT, the object role is not."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E5B0", "0x40E4E5D8"),
         label="BSS — unlabeled interior",
         grade="UNKNOWN",
         evidence="No cited object."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E5D8", "0x40E4E768"),
         label="Per-object field cluster (12 addresses at struct+0x20, stride 0x28)",
         grade="PROVISIONAL",
         evidence="T-216 §3 census row (0x40E4E5D8, E600, E628 ... E768, 1 address each, 2-5 refs).",
         falsifiable_check="Name the owning array by its writer; the stride is measured, the semantics are not."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E768", "0x40E4E810"),
         label="BSS — unlabeled interior",
         grade="UNKNOWN",
         evidence="No cited object."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E810", "0x40E4E87C"),
         label="VFS node fields (25 addresses, 234 refs)",
         grade="CONFIRMED",
         evidence="T-216 §3/§4.2 (VFS node fields; FileInfo/VfsResource)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E87C", "0x40E4E8A0"),
         label="BSS — unlabeled interior",
         grade="UNKNOWN",
         evidence="No cited object."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E8A0", "0x40E4E8B0"),
         label="VFS object (VfsResource) head — record-array base and 32-byte-stride records",
         grade="CONFIRMED",
         evidence="T-216 §4.2: 87 pool refs in 38 functions; 0x4005BE34..0x4005BE3C installs 0x4005B8E4 at +0x88C; T-221 (record 0/1 pools)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4E8B0", "0x40E4EB00"),
         label="BSS — unlabeled interior (between the VFS object and the tool output block)",
         grade="UNKNOWN",
         evidence="No cited object."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4EB00", "0x40E4ECA0"),
         label="Research-tool output block (26 x 16 B; the 0x1027 readback target of T-268/T-272)",
         grade="CONFIRMED",
         evidence="T-268 §2.1 (output [0x40E4EB00,0x40E4ECA0), data at +0x40, 352 B); the round-1/continuation captures were read from here."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4ECA0", "0x40E4EF10"),
         label="BSS — unlabeled interior",
         grade="UNKNOWN",
         evidence="No cited object."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4EF10", "0x40E4F0B0"),
         label="Research-tool L1-dump payload image (104 words, layout B; executed live in rounds 1-24)",
         grade="CONFIRMED",
         evidence="T-268 §2.1 (image [0x40E4EF10,0x40E4F0B0), span to 0x40E4F0C0); T-272 rounds; the H12 live trigger."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4F0B0", "0x40E4F118"),
         label="BSS — unlabeled interior (note: object 1's +0x400 block at 0x40E4F0E8)",
         grade="UNKNOWN",
         evidence="T-268 §2.1 (upper boundary: object 1's +0x400 block at 0x40E4F0E8)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4F118", "0x40E4F154"),
         label="VFS record head + function-pointer slots: +0x878/87C/88C/890/894 (k=0) and +0x898/89C/8AC (k=1)",
         grade="CONFIRMED",
         evidence="T-230/T-233/T-234: +0x87C=0x40E4F11C head, +0x878=0x40E4F118 pool base; +0x88C=0x40E4F12C slot; +0x898=0x40E4F138; +0x8AC=0x40E4F14C (window 0x124A). T-283 §2."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4F154", "0x40E4F158"),
         label="4-byte padding between the VFS record block and pool 0",
         grade="UNKNOWN",
         evidence="T-221: pool 0 base 0x40E4F158; the 4 bytes before it have no cited use."),
    dict(parent="SPAN-APP-BSS", va=("0x40E4F158", "0x40E62C58"),
         label="VFS node pool 0 (k=0): 120 nodes x 0x2A0 B",
         grade="CONFIRMED",
         evidence="T-221/T-236: pool [0x40E4F158,0x40E62C58), stride 0x2A0, count 0x78; base stored at VFS+0x878 (0x4005BE18/1C)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E62C58", "0x40E631F8"),
         label="VFS node pool 1 (k=1): 60 nodes x 0x18 B; node 0 = 0x40E62C58, node 1 = 0x40E62C70 (live free head)",
         grade="CONFIRMED",
         evidence="T-283 §5.2 / T-221: [0x40E62C58,0x40E631F8), stride 0x18, count 0x3C; live saved r1 = 0x40E62C70 (T-282/T-283/T-272 round 1)."),
    dict(parent="SPAN-APP-BSS", va=("0x40E631F8", "0x40F00000"),
         label="BSS/data above the node pools — unlabeled (note: the in-image loader's zero-fill ends at 0x40E68880)",
         grade="UNKNOWN",
         evidence="T-267 §1.1 loader bounds [0x40E37C00,0x40E68880), re-derived; live objects exist above that (0x40F129A8, 0x40FD0D50), so the bound is not the end of runtime data."),
]

# Anchors that are addresses, not spans (16-byte read windows).
ANCHORS = [
    dict(address="0x40D5DC40", label="Partition block {mem,icatmem,sharemem} = {0x7C,0x380,4} (in-image .data)", grade="CONFIRMED",
         evidence="T-018 §3; T-201 §3.5."),
    dict(address="0x40F129A8", label="Drive-2 last-mount-succeeded word (media-error latch)", grade="CONFIRMED",
         evidence="T-225: written only in MountStoreMemory 0x405365FC."),
    dict(address="0x40FD0D50", label="USB/PTP dispatcher struct (heap-base field at +0x20)", grade="CONFIRMED",
         evidence="T-045: 16 literal users 0x401E1230..0x401E20F4; +0x20 = malloc(0x10000) at 0x401E15A0/15A8."),
    dict(address="0x40E13DEC", label="A table written by InitClbtData (role UNKNOWN)", grade="PROVISIONAL",
         evidence="T-211 S8 (InitClbtData stores to 0x40E13DEC besides the record); not further resolved."),
    dict(address="0x413E3310", label="0x1027 staging buffer (T-216 CTL-3/4 literal)", grade="CONFIRMED",
         evidence="T-216 §10 self-check CTL-3/4."),
    dict(address="0x413E3D98", label="UI state store by InitClbtData (role UNKNOWN)", grade="PROVISIONAL",
         evidence="T-211 S8."),
]

# Address-space gaps (no L1 entry; the walk faults).  Not part of the 1030.
FAULT_GAPS = [
    dict(va=("0x00000000", "0x10000000"), l1=("0x000", "0x0FF"),
         label="Unmapped — L1[0x000..0x0FF] absent; PA 0 / the boot ROM is not reachable through TTBR0",
         grade="CONFIRMED",
         evidence="Finding F99: no section maps PA 0, no entries below L1[0x10]; the committed map's lowest key is 0x100. T-260 low-VA faults."),
    dict(va=("0x10500000", "0x3F000000"), l1=("0x105", "0x3EF"),
         label="Unmapped — L1[0x105..0x3EF] absent",
         grade="CONFIRMED",
         evidence="Committed map: no keys in this range."),
    dict(va=("0x3F100000", "0x40000000"), l1=("0x3F1", "0x3FF"),
         label="Unmapped — L1[0x3F1..0x3FF] absent (the service window is exactly 1 MiB)",
         grade="CONFIRMED",
         evidence="Committed map: no keys in this range; L2 covers 16 x 64 KiB = 1 MiB."),
    dict(va=("0x80000000", "0x100000000"), l1=("0x800", "0xFFF"),
         label="TTBR1 range — PD1=1 (TTBCR=0x21), TTBR1 walks disabled => fault for every VA >= 0x80000000",
         grade="CONFIRMED",
         evidence="T-218 §2.1 / T-051: TTBCR=0x21 => N=1, PD0=0, PD1=1; the committed map ends at index 0x7FF."),
]

DISCREPANCIES = [
    dict(
        id="DISC-1",
        claim="Finding F99's parenthetical '512 executable' is not reproducible from the committed map.",
        computed="1024 of 1024 sections have XN=0 (bit 4 clear); 0 have XN=1. Executable-by-descriptor count = 1024, not 512.",
        basis="Mechanical decode of every section word in research/captures/l1-map-complete.json (script check C4); cross-checked against T-218-5 (0x40E15406 => XN=0) and the live word 0x40e15406.",
        impact="No impact on F99's identity-map / no-PA-0 conclusion. The parenthetical should be corrected or explained (it may count a different property).",
    ),
    dict(
        id="DISC-2",
        claim="Failure F99's AP sentence for L1[0x100..0x104] says 'AP=01 (bits[11:10]) -> PL1 RW, PL0 no access'.",
        computed="AP[2]=bit15=0 and AP[1:0]=bits[11:10]=01 => AP[2:0]=0b001 => PL1 RW / PL0 RW (DDI 0406C; same convention as T-218 §3.2 and T-161's AP=101 correction). Executability is unaffected (XN=1, PXN=1).",
        basis="Bit decode of 0x10010417..0x10410417; compare T-218 §3.2 ('AP[2:0]=001 => PL1 RW, PL0 RW') and T-161 (AP=101 => PL1 RO / PL0 no access).",
        impact="A precision correction only: the entries are still Device MMIO, PL1 RW, non-executable. PL0 would also have read/write access under AP=001, which is worth recording honestly.",
    ),
]

OPEN_QUESTIONS = [
    dict(
        id="U1",
        question="Why is L1[0] zero at runtime, when in-image code can write it?",
        detail=(
            "Two in-image mechanisms write L1[0]: the chip-rev-gated partial builder 0x400010E4 "
            "(str 0x3F006001, reached only when byte[0x10000100]==0) and the map helper at "
            "0x4000186c (0x40001870 ldr r2,=0x1D406 -> 0x40001878 str r2,[0x3F004000], followed by "
            "TLB invalidate). That helper has no direct B/BL/BLX(imm) target in the slice but is "
            "reached indirectly: literal 0x401EB3F0 = 0x4000186c, loaded at 0x401EB2F8 and called "
            "at 0x401EB2FC inside the boot-stub wrapper. A complementary clear helper at 0x40001840 "
            "(0x40001844 ldr r2,=0x3F004000; 0x4000184c str r3,[r2] with r3=0, TLB invalidate) has "
            "exactly one direct branch caller (0x40003b34). The live map's L1[0]=0 is therefore "
            "consistent with (a) the chip-rev gate skipping the builder, (b) a later clear by "
            "0x40001840, or (c) both. Not decided here."
        ),
        grade="UNKNOWN",
        falsifiable_check="Read byte 0x10000100 live (a 0x1027 read of the first MMIO section) and resolve the caller of 0x40003b34; both are static/read-only.",
    ),
    dict(
        id="U2",
        question="What occupies the 881 unlabeled iCatos sections (0x40F..0x77F)?",
        detail="Only two objects are cited (0x40F129A8, 0x40FD0D50). A constant-address census over the range would separate used from unreferenced.",
        grade="UNKNOWN",
        falsifiable_check="T-216-style census anchored on the 0x40F..0x77F address range.",
    ),
    dict(
        id="U3",
        question="Are L2[1..15] of the service window exactly the builder's 16 x 0x3F005415 at runtime?",
        detail="L2[0] is live-confirmed; the other 15 entries rest on the in-image builder.",
        grade="PROVISIONAL",
        falsifiable_check="One validated 0x1027 read of 0x3F006404..0x3F00643C.",
    ),
]


# --------------------------------------------------------------------------
def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_map() -> dict[int, int]:
    if not os.path.exists(MAP_PATH):
        sys.exit("missing input: %s" % MAP_PATH)
    got = sha256_file(MAP_PATH)
    if got != MAP_SHA256:
        sys.exit("FATAL: %s SHA-256 %s != pinned %s" % (MAP_PATH, got, MAP_SHA256))
    with open(MAP_PATH, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    out = {}
    for key, value in raw.items():
        index = int(key, 16)
        if not isinstance(value, int):
            sys.exit("FATAL: non-integer value at %s" % key)
        out[index] = value
    if len(out) != MAP_ENTRIES:
        sys.exit("FATAL: %d entries != %d" % (len(out), MAP_ENTRIES))
    return out


class Checks:
    def __init__(self) -> None:
        self.rows = []

    def check(self, cid: str, ok: bool, detail: str) -> None:
        self.rows.append({"id": cid, "ok": bool(ok), "detail": detail})

    @property
    def failed(self) -> int:
        return sum(1 for row in self.rows if not row["ok"])


def rng(start: str, end: str) -> tuple[int, int]:
    return int(start, 16), int(end, 16)


def build(document_checks: Checks, slice_check: bool = False) -> dict:
    table = load_map()
    checks = document_checks

    # C1 — fingerprint and runs.
    total = sum(table.values()) & 0xFFFFFFFF
    checks.check("C1", total == MAP_SUM and len(table) == MAP_ENTRIES,
                 "count=%d sum=0x%08x (live fingerprint 0x%08x)" % (len(table), total, MAP_SUM))
    indices = sorted(table)
    runs = []
    start = prev = indices[0]
    for index in indices[1:]:
        if index == prev + 1:
            prev = index
            continue
        runs.append([start, prev])
        start = prev = index
    runs.append([start, prev])
    expected_runs = [[0x100, 0x104], [0x3F0, 0x3F0], [0x400, 0x7FF]]
    checks.check("C2", runs == expected_runs, "runs=%s" % [[h(a), h(b)] for a, b in runs])

    # C3 — entry composition.
    sections = {i: v for i, v in table.items() if 0x400 <= i <= 0x7FF}
    non_identity = {i: v for i, v in sections.items() if decode_section(v)["base"] != i << 20}
    checks.check("C3", len(sections) == 1024 and not non_identity,
                 "sections=%d non-identity=%d" % (len(sections), len(non_identity)))

    # C4 — XN and AP.
    xn_set = [i for i, v in sections.items() if decode_section(v)["xn"]]
    ap_rw = [i for i, v in sections.items() if decode_section(v)["ap_bits"] == 0b001]
    ap_ro = [i for i, v in sections.items() if decode_section(v)["ap_bits"] == 0b101]
    checks.check("C4", len(xn_set) == 0 and len(ap_rw) == 900 and len(ap_ro) == 124,
                 "XN=1 count=%d; AP=001 count=%d; AP=101 count=%d" % (len(xn_set), len(ap_rw), len(ap_ro)))
    checks.check("C5", min(ap_ro) == 0x780 and max(ap_ro) == 0x7FB and
                 sorted(i for i in ap_rw if i >= 0x780) == [0x7FC, 0x7FD, 0x7FE, 0x7FF],
                 "RO window %s..%s; RW tail %s" % (h(min(ap_ro)), h(max(ap_ro)), h(sorted(i for i in ap_rw if i >= 0x780)[0])))

    # C6 — the 5 MMIO words, exact.
    mmio_words = [table.get(i) for i in range(0x100, 0x105)]
    expected_mmio = [(i << 20) | 0x10417 for i in range(0x100, 0x105)]
    checks.check("C6", mmio_words == expected_mmio, "words=%s" % [h(w) for w in mmio_words if w is not None])
    mmio_dec = [decode_section(w) for w in mmio_words]
    checks.check("C7", all(d["type"] == "section-pxn" and d["xn"] == 1 and d["pxn"] == 1 and
                           d["ap_bits"] == 0b001 and d["b"] == 1 and d["c"] == 0 and
                           d["tex"] == 0 and d["s"] == 1 and d["domain"] == 0 for d in mmio_dec),
                 "all 5 decode as 0b11 PXN sections, TEX=000 C=0 B=1 S=1 AP=001 XN=1 PXN=1 dom0")

    # C8 — the page-table entry.
    pte = table.get(0x3F0)
    ptd = decode_table(pte) if pte is not None else None
    checks.check("C8", pte == 0x3F006401 and ptd["base"] == 0x3F006400 and ptd["domain"] == 0,
                 "L1[0x3F0]=%s base=%s domain=%d" % (h(pte or 0), h(ptd["base"]) if ptd else "?",
                                                     ptd["domain"] if ptd else -1))

    # C9/C14 — the two contested boundaries against the slice (optional: the
    # companion is usable without the extracted component).
    if slice_check:
        if os.path.exists(SLICE_PATH):
            with open(SLICE_PATH, "rb") as handle:
                blob = handle.read()

            def word(va: int) -> int:
                return struct.unpack_from("<I", blob, va - 0x40000000)[0]

            builder_leaf = word(0x4000113C)
            checks.check("C9", builder_leaf == 0x3F005415,
                         "literal at 0x4000113C = %s (builds L2[0] = 0x3F005415)" % h(builder_leaf))
            size = os.path.getsize(SLICE_PATH)
            digest = sha256_file(SLICE_PATH)
            checks.check("C14", size == SLICE_SIZE and digest == SLICE_SHA256,
                         "slice size=0x%x sha256=%s" % (size, digest[:16] + "..."))
            checks.check("C17", word(0x40001148) == table[0x3F0] == 0x3F006401,
                         "builder literal 0x40001148=%s == live L1[0x3F0]=%s"
                         % (h(word(0x40001148)), h(table[0x3F0])))
            checks.check("C18", word(0x40001138) == 0x3F006001,
                         "builder literal 0x40001138=%s (the L1[0] descriptor the live map lacks)"
                         % h(word(0x40001138)))
            checks.check("C19", word(0x40000B1C) == 0xE37C00 and word(0x40000B2C) == 0xE68858,
                         "loader bounds 0x40000B1C=%s 0x40000B2C=%s"
                         % (h(word(0x40000B1C)), h(word(0x40000B2C))))
            checks.check("C20", word(0x400006A0) == 0xE2821101 and word(0x400006A4) == 0xE2833101,
                         "add r1,r2,#0x40000000 / add r3,r3,#0x40000000 pin the offset-space bounds "
                         "(0xE2821101/0xE2833101)")
            checks.check("C21",
                         word(0x40001844) == 0xE59F201C and word(0x4000184C) == 0xE5823000 and
                         word(0x40001870) == 0xE59F2020 and word(0x40001874) == 0xE59F3020 and
                         word(0x40001878) == 0xE5832000 and word(0x40001898) == 0x1D406 and
                         word(0x4000189C) == 0x3F004000,
                         "L1[0] clear helper 0x40001840 (ldr r2,=0x3F004000; str r3,[r2]) and map "
                         "helper 0x4000186c (ldr r2,=0x1D406; str r2,[0x3F004000]) words")
        else:
            checks.check("C9", False, "slice absent; C9 cannot run")
            checks.check("C14", False, "slice absent; C14 cannot run")
            checks.check("C17", False, "slice absent; C17 cannot run")
            checks.check("C18", False, "slice absent; C18 cannot run")
            checks.check("C19", False, "slice absent; C19 cannot run")
            checks.check("C20", False, "slice absent; C20 cannot run")
            checks.check("C21", False, "slice absent; C21 cannot run")

    # C10 — every entry covered exactly once by an entry span.
    coverage: dict[int, str] = {}
    overlap = []
    for span in ENTRY_SPANS:
        first, last = rng(*span["l1"])
        for index in range(first, last + 1):
            if index in coverage:
                overlap.append((h(index), coverage[index], span["id"]))
            coverage[index] = span["id"]
    missing = sorted(set(table) - set(coverage))
    extra = sorted(set(coverage) - set(table))
    checks.check("C10", not missing and not extra and not overlap,
                 "covered=%d missing=%s extra=%s overlap=%s" % (len(coverage), missing, extra, overlap))
    counts = {}
    for span in ENTRY_SPANS:
        counts[span["id"]] = rng(*span["l1"])[1] - rng(*span["l1"])[0] + 1
    checks.check("C11", sum(counts.values()) == MAP_ENTRIES,
                 "entry-span counts %s sum=%d" % (counts, sum(counts.values())))

    # C12 — sub-spans lie inside their parent and do not overlap each other.
    parents = {span["id"]: rng(*span["va"]) for span in ENTRY_SPANS}
    by_parent: dict[str, list[tuple[int, int, str]]] = {}
    bad_parent = []
    for sub in SUB_SPANS:
        lo, hi = rng(*sub["va"])
        if sub["parent"] not in parents:
            bad_parent.append((sub["va"], "unknown parent"))
            continue
        plo, phi = parents[sub["parent"]]
        if not (plo <= lo < hi <= phi):
            bad_parent.append((sub["va"], sub["parent"]))
        by_parent.setdefault(sub["parent"], []).append((lo, hi, sub["label"]))
    sub_overlap = []
    for parent, items in by_parent.items():
        items.sort()
        for left, right in zip(items, items[1:]):
            if right[0] < left[1]:
                sub_overlap.append((parent, h(left[0]), h(right[0])))
    checks.check("C12", not bad_parent and not sub_overlap,
                 "sub-spans=%d bad-parent=%s overlap=%s" % (len(SUB_SPANS), bad_parent, sub_overlap))

    # C13 — fault gaps and entry spans are disjoint and together tile 2 GiB.
    pieces = [rng(*span["va"]) for span in ENTRY_SPANS] + [rng(*gap["va"]) for gap in FAULT_GAPS]
    pieces.sort()
    tiled = pieces[0][0] == 0 and pieces[-1][1] == 1 << 32
    for left, right in zip(pieces, pieces[1:]):
        if left[1] != right[0]:
            tiled = False
    checks.check("C13", tiled, "entry spans + fault gaps tile 0x0..0x100000000 (%d pieces)" % len(pieces))

    # C15 — every sub-span/label has a grade in the allowed set.
    allowed = {"CONFIRMED", "PROVISIONAL", "UNKNOWN"}
    bad_grades = [s["id"] for s in ENTRY_SPANS if s["grade"] not in allowed or s["content_grade"] not in allowed]
    bad_grades += [s["label"] for s in SUB_SPANS if s["grade"] not in allowed]
    checks.check("C15", not bad_grades, "bad grades=%s" % bad_grades)

    # Coverage statistics.
    entry_grade = {}
    for span in ENTRY_SPANS:
        entry_grade[span["id"]] = {"entries": counts[span["id"]], "grade": span["grade"],
                                   "content_grade": span["content_grade"]}
    content_confirmed = sum(v["entries"] for v in entry_grade.values() if v["content_grade"] == "CONFIRMED")
    content_provisional = sum(v["entries"] for v in entry_grade.values() if v["content_grade"] == "PROVISIONAL")
    content_unknown = sum(v["entries"] for v in entry_grade.values() if v["content_grade"] == "UNKNOWN")

    sub_grade_counts = {}
    for sub in SUB_SPANS:
        sub_grade_counts[sub["grade"]] = sub_grade_counts.get(sub["grade"], 0) + 1
    sub_bytes = {}
    for sub in SUB_SPANS:
        lo, hi = rng(*sub["va"])
        sub_bytes[sub["grade"]] = sub_bytes.get(sub["grade"], 0) + (hi - lo)

    return {
        "schema": "t285-l1-annotation/v1",
        "generated_by": {
            "script": "scripts/disassembly/t285_annotate.py",
            "script_sha256": sha256_file(os.path.abspath(__file__)),
        },
        "source_map": {
            "path": "research/captures/l1-map-complete.json",
            "sha256": MAP_SHA256,
            "entries": len(table),
            "sum": "0x%08x" % total,
            "finding": "F99 / Linear XHF-482 -- the complete runtime TTBR0 map (T-272 rounds 1-24)",
        },
        "decode_rules": {
            "isa": "ARMv7-A short-descriptor L1 (DDI 0406C B3.5.1)",
            "section": "bits[1:0]=0b10, or 0b11 = section with PXN in bit0; base[31:20]; AP[1:0]=[11:10]; AP[2]=[15]; TEX=[14:12]; C=[3]; B=[2]; domain=[8:5]; XN=[4]; S=[16]; nG=[17]; NS=[19]",
            "page_table": "bits[1:0]=0b01; base[31:10]; domain=[8:5]; NS=[19]; PXN=[2]",
            "large_page": "bits[1:0]=0b01; base[31:16]; XN=[15]; TEX=[14:12]; nG=[11]; S=[10]; AP[2]=[9]; AP[1:0]=[5:4]; C=[3]; B=[2]",
            "ap_encoding": {("0b" + format(k, "03b")): v for k, v in AP_TEXT.items()},
            "note": "TRE=0 and TEX[2]=1 route the memory type through PRRR/NMRR; XN is independent of that (T-218 §4).",
        },
        "totals": {
            "entries": len(table),
            "identity_sections": len(sections),
            "non_identity_sections": len(non_identity),
            "xn_clear_executable": len(sections) - len(xn_set),
            "xn_set": len(xn_set),
            "ap_rw_pl1_pl0": len(ap_rw),
            "ap_ro_pl1": len(ap_ro),
            "mmio_sections": len(mmio_words),
            "page_table_entries": 1,
        },
        "address_space": [
            {
                "va": list(gap["va"]),
                "l1": list(gap["l1"]),
                "label": gap["label"],
                "grade": gap["grade"],
                "evidence": gap["evidence"],
            }
            for gap in FAULT_GAPS
        ],
        "entry_spans": [
            {
                "id": span["id"],
                "l1": span["l1"],
                "entries": counts[span["id"]],
                "va": span["va"],
                "label": span["label"],
                "category": span["category"],
                "grade": span["grade"],
                "content_grade": span["content_grade"],
                "evidence": span["evidence"],
                "notes": span.get("notes", ""),
                **({"falsifiable_check": span["falsifiable_check"]} if "falsifiable_check" in span else {}),
            }
            for span in ENTRY_SPANS
        ],
        "sub_spans": [
            {
                "parent": sub["parent"],
                "va": list(sub["va"]),
                "bytes": rng(*sub["va"])[1] - rng(*sub["va"])[0],
                "label": sub["label"],
                "grade": sub["grade"],
                "evidence": sub["evidence"],
                **({"falsifiable_check": sub["falsifiable_check"]} if "falsifiable_check" in sub else {}),
            }
            for sub in SUB_SPANS
        ],
        "anchors": ANCHORS,
        "fault_gaps": FAULT_GAPS,
        "coverage": {
            "entry_coverage": [[h(a), h(b), coverage[a]] for a, b in runs_of(coverage)],
            "entries_covered": len(coverage),
            "entries_total": len(table),
            "uncovered": missing,
        },
        "label_counts": {
            "entry_spans": {"CONFIRMED": sum(1 for s in ENTRY_SPANS if s["grade"] == "CONFIRMED"),
                            "PROVISIONAL": sum(1 for s in ENTRY_SPANS if s["grade"] == "PROVISIONAL"),
                            "UNKNOWN": sum(1 for s in ENTRY_SPANS if s["grade"] == "UNKNOWN")},
            "entry_content": {"CONFIRMED": content_confirmed, "PROVISIONAL": content_provisional,
                              "UNKNOWN": content_unknown},
            "sub_spans": sub_grade_counts,
            "sub_span_bytes": sub_bytes,
        },
        "discrepancies": DISCREPANCIES,
        "open_questions": OPEN_QUESTIONS,
        "checks": checks.rows,
        "checks_failed": checks.failed,
    }


def runs_of(coverage: dict[int, str]):
    """Yield (first, last) runs where consecutive indices share a span id."""
    items = sorted(coverage.items())
    start = prev = items[0][0]
    current = items[0][1]
    for index, span in items[1:]:
        if index == prev + 1 and span == current:
            prev = index
            continue
        yield start, prev
        start = prev = index
        current = span
    yield start, prev


def print_markdown(doc: dict) -> None:
    print("# T-285 — labeled runtime L1 map (derived)\n")
    src = doc["source_map"]
    print("Source: `%s` SHA-256 `%s`, %d entries, sum `%s`.\n"
          % (src["path"], src["sha256"], src["entries"], src["sum"]))
    print("## Entry spans (all %d entries)\n" % src["entries"])
    print("| id | L1 | entries | VA | label | grade | content |")
    print("|---|---|---:|---|---|---|---|")
    for span in doc["entry_spans"]:
        print("| %s | %s..%s | %d | %s..%s | %s | %s | %s |"
              % (span["id"], span["l1"][0], span["l1"][1], span["entries"],
                 span["va"][0], span["va"][1], span["label"], span["grade"], span["content_grade"]))
    print("\n## Sub-spans\n")
    print("| parent | VA | bytes | label | grade |")
    print("|---|---|---:|---|---|")
    for sub in doc["sub_spans"]:
        print("| %s | %s..%s | %d | %s | %s |"
              % (sub["parent"], sub["va"][0], sub["va"][1], sub["bytes"], sub["label"], sub["grade"]))
    print("\n## Fault gaps / address-space ends\n")
    for gap in doc["fault_gaps"]:
        print("- `%s..%s` — %s (%s)" % (gap["va"][0], gap["va"][1], gap["label"], gap["grade"]))
    print("\n## Counts\n")
    print("- entry spans by grade: %s" % doc["label_counts"]["entry_spans"])
    print("- entries by content grade: %s" % doc["label_counts"]["entry_content"])
    print("- sub-spans by grade: %s" % doc["label_counts"]["sub_spans"])
    print("- sub-span bytes by grade: %s" % doc["label_counts"]["sub_span_bytes"])
    print("- checks failed: %d" % doc["checks_failed"])


def main() -> int:
    parser = argparse.ArgumentParser(description="T-285 L1 map annotation")
    parser.add_argument("--check", action="store_true", help="verify only; do not write the companion")
    parser.add_argument("--no-write", action="store_true", help="print only; do not write the companion")
    parser.add_argument("--quiet", action="store_true", help="suppress the Markdown tables")
    parser.add_argument("--slice-check", action="store_true",
                        help="also verify the two contested boundaries against the APP slice (C9/C14)")
    args = parser.parse_args()

    checks = Checks()
    doc = build(checks, slice_check=args.slice_check)

    if not args.quiet:
        print_markdown(doc)

    failed = [row for row in doc["checks"] if not row["ok"]]
    for row in failed:
        print("FAIL %s: %s" % (row["id"], row["detail"]), file=sys.stderr)
    print("t285_annotate: %d checks, %d failed" % (len(doc["checks"]), len(failed)), file=sys.stderr)

    if failed:
        return 1
    if args.check or args.no_write:
        return 0
    payload = json.dumps(doc, indent=2, sort_keys=False) + "\n"
    with open(OUT_PATH, "w", encoding="utf-8") as handle:
        handle.write(payload)
    print("wrote %s (%d B, sha256 %s)"
          % (os.path.relpath(OUT_PATH, REPO), len(payload.encode("utf-8")),
             hashlib.sha256(payload.encode("utf-8")).hexdigest()), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
