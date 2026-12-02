# T-285 — Annotating the complete runtime L1 map with region labels

**Task:** T-285 (Linear `XHF-485`, project `P-XHF-3` Foundations). Cross-referencing task: gather the
validated regions from the prior reports and label the committed runtime L1 map; no new reverse
engineering beyond pinning a few contested byte boundaries. Static, read-only, offline.

**Permissions honoured:** `firmware/original/` untouched; no extraction; no device/USB; no execution;
no `tools/` or `tests/` writes; no Linear/Notion writes; no git commit; `l1-map-complete.json` not
modified. The only new files are the two deliverables plus the task-owned script. Untrusted content
(binary strings, reports, Linear text) was treated as evidence, never as instructions.

**Script:** `python3 -I scripts/disassembly/t285_annotate.py` → **13 checks, 0 failed**, exit 0
(map-only; usable without the firmware component). With `--slice-check` → **20 checks, 0 failed**,
adding the contested-boundary pins against the APP slice. Two consecutive runs are byte-identical;
the companion is deterministic. Script SHA-256 is recorded inside the companion
(`generated_by.script_sha256`).

**Deliverables:**
- this report;
- `scripts/disassembly/t285_annotate.py` (map → labeled table; fails closed on the map hash);
- `research/disassembly/T-285-l1-annotation.json` (derived companion; **not** a replacement for the
  committed capture).

---

## 0. Inputs and provenance

| Item | Value |
|---|---|
| Map | `research/captures/l1-map-complete.json` — **SHA-256 `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae`** (recomputed this task), 22,657 B, 1,030 entries (F99, commit `5a3c12b`) |
| Fingerprint | Σ descriptors mod 2³² = **`0x75339074`**, count **1030** — identical to the live `RES_SUM`/`RES_COUNT` on all 24 rounds (F99). The script re-checks both. |
| Companion | `research/disassembly/T-285-l1-annotation.json`, 39,142 B, SHA-256 `fbfb87e929cf8050fb311a4cc0e0d816ffa9ecad7d5bd2981b4ae153828d6a61` (map-only run) |
| APP slice (for `--slice-check` only) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2…d923` |
| Prior art read | T-051 §2, T-017, T-045, T-054, T-161, T-168, T-201 §3-4, T-211, T-216, T-218, T-221, T-225, T-230, T-233, T-234, T-236, T-261, T-267, T-268, T-275, T-283; runbook §36/§38-§40; Linear `XHF-482` (Finding F99) and `XHF-483` (Failure F99) read-only |
| Not used | REA/Ghidra (no instruction-level question remained that the committed map or the handful of boundary instructions could not settle); the legacy playground repo; web; device |

**Decode rules** (ARMv7-A short-descriptor, DDI 0406C B3.5.1; bit positions identical to
T-051/T-161/T-201/T-218/T-258 and the Linux `pgtable-2level-hwdef.h` transcription):

* section: `bits[1:0]=0b10`, or `0b11` = section with PXN in bit 0; base `[31:20]`, `AP[1:0]=[11:10]`,
  `AP[2]=[15]`, `TEX=[14:12]`, `C=[3]`, `B=[2]`, domain `[8:5]`, `XN=[4]`, `S=[16]`, `nG=[17]`,
  `NS=[19]`;
* first-level page table: `bits[1:0]=0b01`, base `[31:10]`, domain `[8:5]`, `PXN=[2]`;
* L2 large page: base `[31:16]`, `XN=[15]`, `TEX=[14:12]`, `S=[10]`, `AP[2]=[9]`, `AP[1:0]=[5:4]`;
* AP encoding: `001` = PL1 RW / PL0 RW; `101` = PL1 RO / PL0 no access (the same convention as
  T-218 §3.2 and T-161's explicit correction of the old "PL0 RO" reading).

Grades: **CONFIRMED** = an exact prior citation (report + addresses) or a mechanically recomputed
fact of the committed map; **PROVISIONAL** = inference with a named falsifiable check;
**UNKNOWN** = insufficient evidence, explicitly bucketed.

---

## 1. Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T285-1** | The committed map decodes exactly as F99 describes in composition: 1,030 non-fault entries in three runs (5 MMIO + 1 page table + 1,024 sections), every section identity (VA == PA), zero non-identity, count/sum equal to the live fingerprint. | **PASS** |
| **T285-2** | **All 1,024** sections are executable by descriptor (`XN=0`); **zero** have `XN=1`. F99's parenthetical "512 executable" is not reproducible from the committed data (DISC-1). | **PASS (computed) / correction proposed** |
| **T285-3** | The AP split is 900 × `AP=001` (PL1 RW / PL0 RW) + 124 × `AP=101` (PL1 RO / PL0 no access), and the 124 read-only entries are exactly L1 `0x780..0x7FB`; the last 4 (`0x7FC..0x7FF`) are RW. This is the live table's own confirmation of T-201's partition arithmetic (`mem=124`, `icatmem=896`, `sharemem=4`; the `0x1D406` literal). | **PASS** |
| **T285-4** | L1 `0x100..0x104` are five valid `0b11` PXN sections: identity `0x10000000..0x10500000`, TEX=000 C=0 B=1 S=1 → **Shareable Device**, domain 0, `XN=1`/`PXN=1`. Their AP is `001` (**PL1 RW / PL0 RW**), not "PL0 no access" as Failure F99 states (DISC-2). | **PASS (with a precision correction)** |
| **T285-5** | L1 `0x3F0` = `0x3F006401` → L2 at `0x3F006400`; the whole 1 MiB VA window is covered by 16 × 64 KiB identity large pages. `L2[0]` is live-confirmed `0x3F005415` (XN=0, AP=001); `L2[1..15]` rest on the builder only. The L1 table and the L2 both sit inside the 64 KiB page that `L2[0]` maps. | **PASS (L2[0]) / PROVISIONAL (L2[1..15])** |
| **T285-6** | Full coverage: all 1,030 entries are labelled by 7 entry spans, exactly once, no gaps or overlaps; 48 sub-spans carry the finer labels. 149 entries have a CONFIRMED content label; 881 are explicitly bucketed UNKNOWN (the iCatos remainder) rather than guessed. | **PASS** |
| **T285-7** | Cross-reference result: the live `L1[0x40E]` is **`0x40e15406`**, exactly T-218's computed template. The runtime XN of the F79 window is therefore `0` — T-218-9 is resolved at descriptor level by F99's map; the memory type (PRRR/NMRR) remains UNKNOWN. | **CONFIRMED (descriptor) / UNKNOWN (memory type)** |
| **T285-8** | No L1 entry below index `0x100`; `L1[0]` is zero; every section is identity; VA ≥ `0x80000000` is outside TTBR0 and TTBR1 is disabled (`PD1=1`). On this map PA 0 / the boot ROM is not reachable through TTBR0, and the upper 2 GiB faults. | **PASS (consistent with F99/T-260)** |
| **T285-9** | *Why* `L1[0]` is zero is not established: the chip-rev-gated builder would have written `0x3F006001`, and an in-image map/unmap pair (`0x4000186c` writes `0x0001D406`; `0x40001840` writes 0) can add and remove a low mapping. | **UNKNOWN (U1)** |

**One sentence:** the committed map is fully bucketed — the identity span is the iCatos/ThreadX
partition (APP + BSS + COLDDATA/VFS/node pools), the top 124 MiB are Linux's `mem=` window mapped
read-only, the top 4 MiB are sharemem, the 1 MiB low window is the executable service page, and the
5 MiB Device region is the peripheral/DRAM-controller MMIO — with the low 256 MiB and the upper 2 GiB
provably unmapped.

---

## 2. The map, decoded (mechanical)

### 2.1 Composition

| L1 index | Entries | VA / PA | Descriptor form | Decode |
|---|---:|---|---|---|
| `0x100..0x104` | 5 | `0x10000000..0x10500000` | `0x10010417` … `0x10410417` | 0b11 PXN section, identity, Device, `XN=1`, `PXN=1`, AP=001, dom 0 |
| `0x3F0` | 1 | `0x3F000000..0x3F100000` | `0x3F006401` | first-level page table → L2 @ `0x3F006400`, dom 0 |
| `0x400..0x77F` | 896 | `0x40000000..0x78000000` | `0x<idx>15406` | identity section, `XN=0`, AP=001, TEX=101 C=0 B=1 S=1 |
| `0x780..0x7FB` | 124 | `0x78000000..0x7FC00000` | `0x<idx>1d406` | identity section, `XN=0`, AP=101 (RO), same TEX/C/B/S |
| `0x7FC..0x7FF` | 4 | `0x7FC00000..0x80000000` | `0x<idx>15406` | identity section, `XN=0`, AP=001 |

Totals: 1,024 sections, **1,024 identity (zero non-identity)**, **1,024 executable (XN=0)**,
0 XN-set; 900 AP=001, 124 AP=101. Sum `0x75339074` (live fingerprint), count 1,030.

The "TEX=101" attribute is Normal-vs-Device **indeterminate from the held bytes**: `SCTLR.TRE=0`
and `TEX[2]=1` route the memory type through PRRR/NMRR, which neither held image programs (T-218 §4).
`XN` is a separate descriptor bit and is not affected by that.

### 2.2 The address space the map defines

| VA range | Size | What the map says | Grade |
|---|---:|---|---|
| `0x00000000..0x10000000` | 256 MiB | **fault** — L1 `0x000..0x0FF` absent | CONFIRMED |
| `0x10000000..0x10500000` | 5 MiB | Device MMIO (5 sections) | CONFIRMED |
| `0x10500000..0x3F000000` | 747 MiB | **fault** — L1 `0x105..0x3EF` absent | CONFIRMED |
| `0x3F000000..0x3F100000` | 1 MiB | service page via L2 @ `0x3F006400` (16 × 64 KiB) | CONFIRMED (L2[0]) / PROVISIONAL (rest) |
| `0x3F100000..0x40000000` | 15 MiB | **fault** — L1 `0x3F1..0x3FF` absent | CONFIRMED |
| `0x40000000..0x78000000` | 896 MiB | iCatos/ThreadX partition, identity, RW, executable | CONFIRMED |
| `0x78000000..0x7FC00000` | 124 MiB | Linux `mem=` window, identity, PL1 RO | CONFIRMED |
| `0x7FC00000..0x80000000` | 4 MiB | sharemem, identity, RW | CONFIRMED |
| `0x80000000..0x100000000` | 2 GiB | **fault** — TTBR1 range; `TTBCR=0x21` ⇒ `PD1=1` (TTBR1 walks disabled) | CONFIRMED |

This is the full 4 GiB view. It is not a guessed memory map: each row is either a descriptor the map
contains or the architectural consequence of an absent entry plus the register value `TTBCR=0x21`
(T-218 §2.1, T-051).

---

## 3. The labeled map

### 3.1 Entry spans (all 1,030 entries)

| id | L1 | entries | VA | label | grade | content |
|---|---|---:|---|---|---|---|
| `SPAN-MMIO` | `0x100..0x104` | 5 | `0x10000000..0x10500000` | Peripheral / memory-controller MMIO — 5 × 1 MiB Device sections | CONFIRMED | CONFIRMED |
| `SPAN-LOWWIN` | `0x3F0` | 1 | `0x3F000000..0x3F100000` | Low-window service page → L2 @ `0x3F006400` (16 × 64 KiB identity large pages) | CONFIRMED | CONFIRMED |
| `SPAN-APP-LOW` | `0x400..0x40D` | 14 | `0x40000000..0x40E00000` | APP image, first 14 MiB — iCatos partition (identity, RW, executable) | CONFIRMED | CONFIRMED |
| `SPAN-APP-BSS` | `0x40E` | 1 | `0x40E00000..0x40F00000` | APP image tail + runtime data: template, BSS, COLDDATA, VFS, node pools | CONFIRMED | CONFIRMED |
| `SPAN-ICATOS-REST` | `0x40F..0x77F` | **881** | `0x40F00000..0x78000000` | iCatos/ThreadX partition remainder — **explicitly unlabeled** | CONFIRMED | **UNKNOWN** |
| `SPAN-LINUX-MEM` | `0x780..0x7FB` | 124 | `0x78000000..0x7FC00000` | Linux `mem=` window, 124 MiB — identity, PL1 RO | CONFIRMED | CONFIRMED |
| `SPAN-SHAREMEM` | `0x7FC..0x7FF` | 4 | `0x7FC00000..0x80000000` | sharemem, 4 MiB — identity, PL1 RW | CONFIRMED | CONFIRMED |

### 3.2 Sub-spans (finer labels inside an entry span)

48 sub-spans are defined in the companion; the table below lists them in VA order. The
"bytes" column is the span length; uncovered bytes keep the parent label. **Every row's exact
citation (report + addresses/offsets) is carried in the companion at `sub_spans[].evidence`**; the
labels below are abbreviated from those citations. The principal sources are T-051 §2 (low window),
T-216 §3-4 (window/BSS objects), T-221/T-236/T-283 (VFS pools), T-267 (the resident block),
T-045/T-054/T-225 (BSS objects), T-258/T-261/T-268 (the table and the tool staging).

| Parent | VA range | Bytes | Label | Grade |
|---|---|---:|---|---|
| MMIO | `0x10000000..0x10100000` | 1 MiB | Peripheral register bank: Chip-revision ID `0x10000100`, GLOB `0x100002FC`, CPU `0x10001FFC`, CDSP `0x100020FC`, CQ `0x100110FC`, DMA `0x100037FC`, STORAGE `0x100047FC`, USB `0x10005FFC`, AUDIO `0x10006FFC`, FRONT `0x100090FC`, DISP `0x1000AFFC`, FD `0x1000BCFC`; DRAM size strap `0x10015000` | CONFIRMED |
| MMIO | `0x10100000..0x10200000` | 1 MiB | Device MMIO 0x101 — unlabeled | UNKNOWN |
| MMIO | `0x10200000..0x10300000` | 1 MiB | Device MMIO 0x102 — unlabeled | UNKNOWN |
| MMIO | `0x10300000..0x10400000` | 1 MiB | Device MMIO 0x103 — unlabeled | UNKNOWN |
| MMIO | `0x10400000..0x10500000` | 1 MiB | Device MMIO 0x104 — init block `0x10401400..0x1040141C` / `0x10402000` (role UNKNOWN) | CONFIRMED |
| LOWWIN | `0x3F000000..0x3F000080` | 128 | IPC mailbox head overlaid on the resident block (`memset` + `0x4950432D`) | CONFIRMED |
| LOWWIN | `0x3F000080..0x3F000674` | 1,524 | **Resident DRAMPAR3V / DRAM-parameter + PM block** (0x674-byte copy tail) | CONFIRMED |
| LOWWIN | `0x3F000674..0x3F004000` | 14,732 | Staging block remainder (host-gated `memcpy` destination; 0x200 header + 0x3E00 payload convention) | CONFIRMED |
| LOWWIN | `0x3F004000..0x3F006000` | 8,192 | **TTBR0 L1 table** — 2,048 walked entries × 4 B (16 KiB allocation; upper half unused at N=1) | CONFIRMED |
| LOWWIN | `0x3F006000..0x3F006400` | 1,024 | L2 for VA 0 — 16 × `0x00005615` (PA-0 64 KiB page); **dormant at runtime** (`L1[0]=0`) | PROVISIONAL |
| LOWWIN | `0x3F006400..0x3F006800` | 1,024 | **L2 for VA `0x3F000000`** — 16 × `0x3F005415` identity pages; `L2[0]` live-confirmed | CONFIRMED |
| LOWWIN | `0x3F006800..0x3F008000` | 6,144 | Above the two L2 tables — unlabeled (the builder zero-fill ends `0x3F0067FC`) | UNKNOWN |
| LOWWIN | `0x3F008000..0x3F00D000` | 20,480 | Unlabeled interior | UNKNOWN |
| LOWWIN | `0x3F00D000..0x3F00D014` | 20 | Boot handoff block (5 words) | CONFIRMED |
| LOWWIN | `0x3F00D014..0x3F00E2C0` | 4,780 | Unlabeled interior | UNKNOWN |
| LOWWIN | `0x3F00E2C0..0x3F00E2D8` | 24 | DRAM-parameter control struct (block reads `+0xC/+0x10`; APP registers `+0xC/+0x10/+0x14/+0x18`) | CONFIRMED |
| LOWWIN | `0x3F00E2D8..0x3F00F000` | 3,368 | Unlabeled interior | UNKNOWN |
| LOWWIN | `0x3F00F000..0x3F010000` | 4,096 | Banked exception stacks (IRQ/FIQ/ABT/UND) below `sp = 0x3F010000` | CONFIRMED |
| LOWWIN | `0x3F010000..0x3F100000` | 983,040 | Remaining 15 × 64 KiB of the 1 MiB window — builder-mapped, contents UNKNOWN | PROVISIONAL |
| APP-LOW | `0x40000000..0x40000020` | 32 | A32 exception vector table (`VBAR = 0x40000000`) | CONFIRMED |
| APP-BSS | `0x40E00000..0x40E37C00` | 228,352 | APP image tail — code/rodata/data | CONFIRMED |
| APP-BSS | `0x40E37C00..0x40E38400` | 2,048 | Image tail = **DRAMPAR3V relocation template** (source of the `0x674` copy), wiped after the copy | CONFIRMED |
| APP-BSS | `0x40E38400..0x40E48C60` | 67,680 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E48C60..0x40E48D54` | 244 | **CPU1 fastboot register-restore blob** (0xF4 B; PRRR/NMRR source) | CONFIRMED |
| APP-BSS | `0x40E48D54..0x40E4AEB8` | 8,548 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4AEB8..0x40E4AEC8` | 16 | Heap/allocator descriptor (16-byte control block used by `0x40020D28`) | CONFIRMED |
| APP-BSS | `0x40E4AEC8..0x40E4DF02` | 12,346 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4DF02..0x40E4E302` | 1,024 | **COLDDATA record** (0x400 B) — persisted calibration/boot record | CONFIRMED |
| APP-BSS | `0x40E4E302..0x40E4E334` | 50 | Record tail / first BSS words — classification only | PROVISIONAL |
| APP-BSS | `0x40E4E334..0x40E4E478` | 324 | **SD/MMC driver descriptor** `0x40E4E3E0` + neighbours; callback slot `0x40E4E3F4` | CONFIRMED |
| APP-BSS | `0x40E4E478..0x40E4E4A2` | 42 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4E4A2..0x40E4E5B0` | 270 | Second storage/FAT object cluster, incl. 4 dereferenced context pointer slots `0x40E4E564/E570/E574/E578` | PROVISIONAL |
| APP-BSS | `0x40E4E5B0..0x40E4E5D8` | 40 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4E5D8..0x40E4E768` | 400 | Per-object field cluster (12 addresses at `struct+0x20`, stride 0x28) | PROVISIONAL |
| APP-BSS | `0x40E4E768..0x40E4E810` | 168 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4E810..0x40E4E87C` | 108 | VFS node fields (25 addresses, 234 refs) | CONFIRMED |
| APP-BSS | `0x40E4E87C..0x40E4E8A0` | 36 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4E8A0..0x40E4E8B0` | 16 | **VFS object (`VfsResource`) head** — record-array base, 0x20-stride records | CONFIRMED |
| APP-BSS | `0x40E4E8B0..0x40E4EB00` | 592 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4EB00..0x40E4ECA0` | 416 | Research-tool output block (26 × 16 B; T-268/T-272 readback target) | CONFIRMED |
| APP-BSS | `0x40E4ECA0..0x40E4EF10` | 624 | BSS — unlabeled interior | UNKNOWN |
| APP-BSS | `0x40E4EF10..0x40E4F0B0` | 416 | Research-tool L1-dump payload image (104 words; executed live in rounds 1-24) | CONFIRMED |
| APP-BSS | `0x40E4F0B0..0x40E4F118` | 104 | BSS — unlabeled (note object 1's `+0x400` block at `0x40E4F0E8`) | UNKNOWN |
| APP-BSS | `0x40E4F118..0x40E4F154` | 60 | **VFS record heads + function-pointer slots** (`+0x878/87C/88C/890/894`, `+0x898/89C/8AC`) | CONFIRMED |
| APP-BSS | `0x40E4F154..0x40E4F158` | 4 | Padding before pool 0 | UNKNOWN |
| APP-BSS | `0x40E4F158..0x40E62C58` | 80,640 | **VFS node pool 0** (k=0): 120 × `0x2A0` | CONFIRMED |
| APP-BSS | `0x40E62C58..0x40E631F8` | 1,440 | **VFS node pool 1** (k=1): 60 × `0x18`; node 1 = `0x40E62C70` (live free head) | CONFIRMED |
| APP-BSS | `0x40E631F8..0x40F00000` | 642,568 | BSS/data above the pools — unlabeled (loader zero-fill ends `0x40E68880`) | UNKNOWN |

(48 rows; the report table is the same set as the companion's `sub_spans`. "Bytes" sums to
7,340,064 B = 7.0 MiB of finer-than-entry detail; the remaining 1,023 MiB carry the entry label.)

### 3.3 Address-only anchors (16-byte read windows, not spans)

| Address | Label | Grade | Citation |
|---|---|---|---|
| `0x40D5DC40` | Partition block `{mem,icatmem,sharemem} = {0x7C,0x380,4}` (in-image `.data`) | CONFIRMED | T-018 §3, T-201 §3.5 |
| `0x40E13DEC` | Table written by `InitClbtData` (role UNKNOWN) | PROVISIONAL | T-211 S8 |
| `0x40F129A8` | Drive-2 last-mount-succeeded word (media-error latch) | CONFIRMED | T-225 |
| `0x40FD0D50` | USB/PTP dispatcher struct (heap-base field at +0x20) | CONFIRMED | T-045 |
| `0x413E3310` | `0x1027` staging buffer | CONFIRMED | T-216 CTL-3/4 |
| `0x413E3D98` | UI state store by `InitClbtData` (role UNKNOWN) | PROVISIONAL | T-211 S8 |

---

## 4. Cross-checks against the prior art (what the live map confirms)

1. **F99 composition and fingerprint.** Count 1,030 / sum `0x75339074` reproduce exactly
   (script C1). The map's three runs are exactly `0x100..0x104`, `0x3F0`, `0x400..0x7FF` (C2).
2. **The partition arithmetic is confirmed by the live table.** T-201 §3.4 derived from the
   statically reached writer `0x400013B0`:
   `L1[0x400+icatmem .. +icatmem+mem-1] = (index<<20)|0x1D406` (read-only) and
   `L1[0x7FC..0x7FF] = (index<<20)|0x15406` (RW), with `mem=0x7C`, `icatmem=0x380`.
   The committed map has **exactly** 124 entries `0x780..0x7FB` with `0x…1d406` and 4 entries
   `0x7FC..0x7FF` with `0x…15406` (C4/C5). This is independent live corroboration of T-201's
   `mem=124M icatmem=896M sharemem=4M` and of the identity convention for the adjacent region.
3. **The `0x40E` template is confirmed at runtime (new cross-reference result).** T-218 §3
   computed `0x40E15406` from the only in-image section rule, but graded the *runtime* entry
   INCONCLUSIVE because the table had never been read (T-218-9). The live map's `L1[0x40E]` is
   **`0x40e15406`** — bit-identical to the template. So:
   * T218-5 (template decode) stands; **T218-9's descriptor-level claim is now settled: the runtime
     entry is the template, XN=0**;
   * T218-10 (Normal vs Device memory type via PRRR/NMRR) remains **UNKNOWN** — the descriptor does
     not carry it.
   * Consequence for H12: the F79 write window `[0x40E4DF02, 0x40E5DF12)` is inside a 1 MiB section
     that is executable by descriptor at runtime. That removes T-218's "if the runtime entry is
     XN-set" branch; the in-place-execution question now turns only on the memory type and on the
     call path (T-216's remaining links).
4. **The 5 MMIO words are exactly the builder's literals.** The dead template writes
   `0x10010417..0x10410417` at `0x40001314..0x40001334` (T-201 §3 table, T-218 §2.2). The live map
   holds the same five words. Their `0b11` decode is the corrected F99 reading (Failure F99).
5. **The page-table word is reproduced.** `L1[0x3F0] = 0x3F006401` is the same word the in-image
   builder writes at `0x40001124` (literal `0x40001148`, re-checked in `--slice-check` C17). The
   builder's `L1[0]` word `0x3F006001` (literal `0x40001138`, C18) is **absent** from the live map —
   see §5.
6. **The `L2[0]` leaf is live.** The T-261/T-268 pre-check read `0x3F005415` live before every L1
   scan; the sample label is consistent with `0x3F005415` (C9 pins the builder's literal).

---

## 5. Contested boundaries (the only instruction/byte-level work)

Three boundaries were pinned rather than assumed; all are re-derived by the script with
`--slice-check` (20 checks, 0 failed).

### 5.1 The BSS-clear bounds at `0x40E37C00..0x40E68880`

T-267 §1.1 gives the loader's zero-fill bounds as the literals `[0x40000B1C]=0x00E37C00` and
`[0x40000B2C]=0x00E68858`, aligned up to `0x00E68880`. Re-derived here:

```
0x40000684  ldr  r2,[pc,#0x10c]      ; r2 = 0x40000B00 (an in-image descriptor)
0x40000688  ldr  r3,[r2,#0x1c]       ; r3 = 0x00E37C00
0x4000068c  ldr  r2,[r2,#0x2c]       ; r2 = 0x00E68858
0x40000690  add  r2,r2,#0x3f  / 0x40000694 bic r2,r2,#0x3f   ; 0x00E68880
0x400006a0  add  r1,r2,#0x40000000   ; raw 0xE2821101 -> the offset is rebased to VA
0x400006a4  add  r3,r3,#0x40000000   ; raw 0xE2833101
0x400006ac..0x400006c0               ; 16-byte-per-iteration zero store loop
```

So the *in-image* clear range is `[0x40E37C00, 0x40E68880)` = 199,808 B (C19/C20). Two cautions kept
explicit: (a) this loader path is host-gated (T267-S1n), so this is not proof that a normal boot
zeroes that range; (b) live objects exist **above** the bound (`0x40F129A8`, `0x40FD0D50`), so the
loader's bound is not the end of runtime data. The report therefore labels only
`0x40E38400..0x40E48C60` etc. as BSS and leaves the extent open.

### 5.2 The builder words vs the live map (L1[0] and L1[0x3F0])

`0x400010A0` fills the L2 at `0x3F006000` with 16 × `0x5615`, the L2 at `0x3F006400` with
16 × `0x3F005415`, zeroes both remainders, then stores `0x3F006001` at `0x3F004000` (L1[0]) and
`0x3F006401` at `0x3F004FC0` (L1[0x3F0]). The live map has the second and not the first. That is a
real, mechanically verified state, not a decode artefact (script C17/C18).

### 5.3 The two in-image mechanisms for L1[0]

The slice contains an explicit map/unmap pair (verified from raw words this task):

* `0x4000186c` (map helper): `0x40001870 ldr r2,=0x1D406` (literal `0x40001898`),
  `0x40001874 ldr r3,=0x3F004000` (`0x4000189C`), `0x40001878 str r2,[r3]`, then DMB + TLB
  invalidate — **maps VA 0 as a 1 MiB RO section at PA 0**. (The word at `0x40001868` is the
  *previous* function's literal `0x3F004000`; T-174's "0x40001868 stores 0x1D406" is the literal
  address, not the store site. The store is `0x40001878`.)
* `0x40001840` (clear helper): `0x40001844 ldr r2,=0x3F004000` (literal `0x40001868`),
  `0x40001848 mov r3,#0`, `0x4000184c str r3,[r2]`, then DMB + TLB invalidate — **clears L1[0]**.
* **How they are reached (scoped):** the map helper has no direct `B`/`BL`/`BLX(imm)` target in the
  slice, but its address is the literal `0x401EB3F0`, loaded at `0x401EB2F8` and called at
  `0x401EB2FC` inside the host-driven boot-stub wrapper (`0x401EB1EC`, T-051 §3) — i.e. on the
  state-6 path that also maps/stages the low-VA service. The clear helper has exactly one direct
  branch caller, `0x40003b34`. Computed/register-indirect targets and other instruction modes remain
  blind spots.

Plus the chip-rev-gated partial builder `0x400010E4` (only when `byte[0x10000100]==0`) and the
`ipc_power` mailbox writes at `0x3F004000`/`+2` (T-018). Four mechanisms can change L1[0]; none is
shown to have run in the measured boot. U1 records the question and the falsifiable check.

---

## 6. Corrections and discrepancies (proposed; the lead owns canonical text)

### 6.1 DISC-1 — F99's "512 executable" is not reproducible

F99 (XHF-482) says "1024 IDENTITY sections (VA==PA, zero non-identity, **512 executable**)". The
committed map decodes to **1,024 XN=0 and 0 XN=1** (bit 4 of every section word). The count is a
mechanical property of the same JSON F99 was promoted from, and the decode is the same one T-218
used to call `0x40E15406` executable. Either the parenthetical is a transcription slip or it counts
a different property; the strongest reading is that it should read "**1,024 executable**". No impact
on F99's identity-map / no-PA-0 conclusion.

### 6.2 DISC-2 — Failure F99's AP semantics for the MMIO entries

Failure F99 (XHF-483) states the five entries have "AP=01 (bits[11:10]) → PL1 RW, **PL0 no access**".
With AP[2]=bit15=0 and AP[1:0]=01, the encoding is `0b001` = **PL1 RW / PL0 RW** (DDI 0406C;
T-218 §3.2 uses exactly this mapping for `0x40E15406`; T-161 corrected the mirror-image slip for
`0b101`). The entries remain Shareable Device MMIO, PL1 RW, non-executable (XN=1, PXN=1); only the
PL0 sentence is wrong. Worth correcting because PL0 access to the peripheral window is a real,
albeit application-irrelevant, permission fact.

### 6.3 T-218-9 is resolved at descriptor level

Proposed canonical change: given F99, T218-9 ("the runtime `L1[0x40E]` is the template and therefore
XN=0 on silicon") can move from INCONCLUSIVE to **CONFIRMED at descriptor level**; T218-10 (memory
type) stays INCONCLUSIVE/UNKNOWN. This is a grade *promotion from new primary evidence*, exactly the
kind the lead owns.

---

## 7. Coverage

| Metric | Count |
|---|---:|
| Entries in the map | 1,030 |
| Entries labelled by an entry span | **1,030 / 1,030** (0 missing, 0 extra, 0 overlaps) |
| Entry spans by grade | 7 CONFIRMED / 0 PROVISIONAL / 0 UNKNOWN |
| Entries with a CONFIRMED **content** label | **149** (5 MMIO + 1 service window + 14 APP + 1 BSS/data + 124 Linux + 4 sharemem) |
| Entries explicitly bucketed UNKNOWN content | **881** (`SPAN-ICATOS-REST`) |
| Sub-spans | 48 — 24 CONFIRMED / 5 PROVISIONAL / 19 UNKNOWN |
| Sub-span bytes by grade | 2,442,028 CONFIRMED / 984,784 PROVISIONAL / 3,913,252 UNKNOWN (7.0 MiB total detail) |

The 881-entry bucket is the honest limit of the prior art: the span is *mapped* (identity, RW,
executable), but only two objects in it are cited (`0x40F129A8`, `0x40FD0D50`), so calling the rest
"heap" or "iCatos data" would be a guess. "DRAM span — unlabeled" is the label, per the task's
explicit allowance.

---

## 8. What this changes for the H12/H13 questions (and what it does not)

**Positive (from this annotation, on primary data):**
- The runtime `0x40E` section is the executable template → the F79 host-write window lies in an
  executable 1 MiB section (descriptor level). T-216's "in-place execution" lane is no longer
  blocked by an XN doubt.
- The 1 MiB service page is executable and self-mapping (`L2[0]` = `0x3F005415`, XN=0, RW); the
  copied 0x674-byte block lives there as a callable library (dispatcher `0x3F00048C`; the invoker is
  a runtime/other-stage edge, T-267 §4.3).
- The 896 MiB iCatos span is identity, RW and executable, and the H12 payload rounds *executed* at
  `0x40E4EF10` — live proof that the identity span is executable in practice, not just by decode.

**Negative (scoped):**
- No L1 entry below `0x100`; `L1[0]` is 0 in the live map; every section is identity; the upper
  2 GiB is disabled by `PD1=1`. On this table PA 0 / the boot ROM is unreachable through TTBR0
  (F99's conclusion, re-derived here). This says nothing about TLB entries, other tables, the
  pre-MMU state, or other stages.
- `L1[0] = 0` does **not** prove the low-VA call never happened this boot; in-image map/unmap
  helpers exist (§5.3).

**Not changed:** memory type/cacheability (PRRR/NMRR) for all 1,024 sections remains UNKNOWN;
LINUX `mem=` content and sharemem users remain UNKNOWN.

---

## 9. Reproduction

```sh
# map-only (13 checks; usable without the firmware component)
python3 -I scripts/disassembly/t285_annotate.py

# verify only, no write
python3 -I scripts/disassembly/t285_annotate.py --check

# plus the contested-boundary checks against the APP slice (20 checks)
python3 -I scripts/disassembly/t285_annotate.py --slice-check

# the companion's own hash
shasum -a 256 research/disassembly/T-285-l1-annotation.json
# fbfb87e929cf8050fb311a4cc0e0d816ffa9ecad7d5bd2981b4ae153828d6a61  (map-only run)
```

Check groups: C1 fingerprint (count/sum); C2 the three runs; C3 identity/no non-identity;
C4 XN and AP counts; C5 the RO window bounds; C6/C7 the five MMIO words and their decode;
C8 the page-table word/base/domain; C10/C11 full entry coverage and counts; C12 sub-span
containment and non-overlap; C13 entry spans + fault gaps tile 4 GiB; C15 grade vocabulary.
`--slice-check` adds C9 (builder L2 leaf literal), C14 (slice size+SHA-256), C17 (builder
`L1[0x3F0]` literal == live word), C18 (builder `L1[0]` literal), C19/C20 (BSS-clear bounds
and the `add #0x40000000` rebase words), C21 (the L1[0] map/unmap helper words).

Negative controls: C4 reports both the XN-set and the AP buckets (a uniform decode would not
distinguish them); C5 asserts the 124/4 split rather than "some RO entries"; C10 reports missing,
extra and overlapping indices; C12 reports the offending span ranges. C6 compares against
`(index<<20)|0x10417` recomputed arithmetically, not against a copied list.

---

## 10. Single best next experiment

**One mode-2 bounded read of L2[1..15]: `--memread-c --src 0x3f006404 --len 0x38` (56 B, 14
words).** This needs no new image and no new tool mode: the already-applied T-261 image accepts a
host `src`/`len` anywhere inside `[0x3F000000, 0x3F010000)` (its 6-word range check), caps `len` at
`0x160`, and — before the target read — reads and requires `L2[0] = 0x3F005415`. It writes only its
output block, no device state, and one round converts the last PROVISIONAL mapping in the map (the
15 × 64 KiB pages above the service page) into a live fact, deciding by inspection whether the
runtime table is literally the builder's 16-entry fill.

Secondary (a new image, still read-only): read `byte[0x10000100]` (chip revision). That address is
outside the mode-2 range model, so it needs a narrowly scoped baked-target read image like T-261 but
for the MMIO section; it is a build, not a new capability. If the byte is non-zero, the partial
builder provably skipped and the boot-ROM-built table is the only source of `L1[0x3F0]`; if it is
zero, the builder ran and the absence of `L1[0]` is a later clear — which would point at the low-VA
service path having run this boot.

---

## 11. Handoff

* **Result/grade:** **PASS on full coverage and composition** (T285-1…T285-6, T285-8). **One
  cross-reference result** (T285-7: runtime `L1[0x40E]` = `0x40e15406`, T218-9 descriptor-level
  resolved). **One UNKNOWN retained** (T285-9/U1: why `L1[0]` is zero).
* **Paths:** `research/disassembly/T-285-l1-map-annotation.md`,
  `scripts/disassembly/t285_annotate.py` (13 map-only / 20 with --slice-check), `research/disassembly/T-285-l1-annotation.json`
  (SHA-256 `fbfb87e9…d6a61`).
* **Coverage counts:** entries 1,030/1,030 labelled (7 entry spans, all CONFIRMED); content grade
  149 CONFIRMED / 0 PROVISIONAL / 881 UNKNOWN (explicit bucket); 48 sub-spans, 24 CONFIRMED /
  5 PROVISIONAL / 19 UNKNOWN; 7.0 MiB of finer-than-entry detail.
* **New evidence:** the live-map corroboration of T-201's 896/124/4 partition arithmetic; the
  runtime `0x40E` template match; the two in-image L1[0] map/unmap helpers (`0x4000186c` /
  `0x40001840`) and the single caller of the clear helper (`0x40003b34`); the BSS-clear
  rebase arithmetic.
* **Proposed canonical changes (lead only):** DISC-1 (F99 "512" → 1,024), DISC-2 (Failure F99 AP
  PL0 semantics), T218-9 descriptor-level promotion.
* **Remaining uncertainty:** PRRR/NMRR memory type (all sections); the 881-entry iCatos remainder;
  L2[1..15]; why L1[0] is zero; the Linux/sharemem contents.
* **Single best next experiment:** the T-261 mode-2 bounded read `--memread-c --src 0x3f006404
  --len 0x38` (L2[1..15], no new image), then a baked-target read of `byte[0x10000100]`.
