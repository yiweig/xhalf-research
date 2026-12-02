# T-267 — Which stage writes `[0x3F000000, 0x3F000674)` on a normal boot?

**Task:** T-267 (disassembly-analyst). **Charter:** owner direction 2026-12-01, H13-first; static,
read-only, offline. No device, no execution/emulation, no writes under `firmware/`, no extraction,
no Linear/Notion writes. Nothing here is promoted — the lead owns canonical grades after independent
validation.

**Script:** `python3 -I scripts/disassembly/t267_block_writer.py` → **58 checks, 0 failed, exit 0**
(exit 1 on a self-check failure, exceptions on a missing/mismatched pinned input). Two consecutive
`--summary` runs are byte-identical; output SHA-256 `525c4215…fe59`. Script SHA-256
`cdb27b4089087a32f69c58302632ea6ea8d8c2eb4e0be3b48b23143f55cd54ef`.

---

## 0. Inputs, conventions, result

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified, fail-closed) |
| First stage / updater | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| Earlier versions | `firmware/original/{1.01,1.20,1.30,2.00}/FPUPDATE.DAT`, SHA-256 as in `research/firmware-format/container-map.md` §1; **read in place, nothing extracted** |
| Live capture | `research/captures/boundedread-stage3b-capture-2026-12-01.txt`, 2,262 B, SHA-256 `7e07280ad13eb59142ed99eca7d476a76acf4274d363a57bd42b4397aa3ee0ad` |
| Block | SHA-256 `d84750d2654065b9908e6d7651af2bc1aa9ac517e7561b563e5cb97008b79a6b`, 1,652 B (`0x674`) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash gate, A32 branch decoder); own raw-word decoders in the script. No Ghidra/REA (the claims are byte/bit facts). |
| Mapping | `VA = 0x40000000 + file_offset` is the link mapping (PROVISIONAL); PA is separate. Every range is end-exclusive `[start, end)`. |

### Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T267-S1** | The only in-slice route to the copy loop is `0x4000022C (b) → 0x40000338 → … → 0x400005F4`; `0x40000200` is referenced only by the static stub literal `0x401ED170`, taken only when the handoff's `pbaseBuf == 0x40000000`, in the host-driven state-6 updater body. A second gate inside the loader reads a recovery descriptor at `0x3F000000` and bails when it is zero (it is zero in the measured normal-boot head). | **PASS (census + gates)** |
| **T267-S1n** | "A normal boot executes the APP loader" is **not** demonstrated by any held byte; the only demonstrated entry is a host USB request path. | **INCONCLUSIVE (scoped negative, evidence leans against)** |
| **T267-S2** | The full `0x674` block exists exactly once in each of the four APP images (byte-identical, at the end of the component, `-0x800`; 1.20 `-0x780`) and in no other held component: absent from the updater window (identical in all four versions), the zImage and the SquashFS. | **PASS (positive/negative), boot ROM not held** |
| **T267-S3** | `0x3F000000` is a 64 KB window mapped identity (VA→PA `0x3F005415`) and used as the reset stack (`0x3F010000`) and page table (`0x3F004000`) from the first APP instructions. The held bytes favour an on-chip/internal RAM (16 MB below the image base; Linux maps it in `spca6500_internal_map` as `MT_MEMORY_RW`) but do **not** prove SRAM vs a pre-initialised DRAM window. Retention across soft-off is **UNKNOWN**. | **INCONCLUSIVE** |
| **T267-S4** | The block's parser expects the two-word header `"DRAM"+"PAR3"` ("DRAMPAR3V"). Its halfword checksum and its TLV record walk reproduce the container's own `DRAMPAR3V` block exactly (sum `0x6F8B`; 169 records ending at `base+0x366`). The block is a DRAM-parameter-table executor plus MMU/cache helpers; the APP's normal code registers its callbacks at `0x3F00E2C0`. | **PASS (format), PROVISIONAL (role)** |
| **T267-W** | **Normal-boot writer: INCONCLUSIVE.** (a) The APP loader is a real DIRECT copy mechanism but is host-gated; (b) no held earlier stage carries the bytes, so (b) would require the unheld boot ROM; (c) SRAM retention from an earlier update/recovery session cannot be excluded. The block being a live runtime library that the APP configures points at a **pre-APP/boot-stage writer as the leading PROVISIONAL candidate**, not at a normal in-APP call. | **INCONCLUSIVE** |

**One-sentence result:** the APP's `0x674` copy mechanism is real but sits on a host-triggered
updater path, not on the reset path; no held image except the APP carries the block; and the data
show it is a live DRAM-parameter/PM library, so the leading — but unproven — writer is an
earlier (boot-ROM) stage, with SRAM retention as the unexcluded alternative.

---

## 1. S1 — callers of `0x40000338`, the gates, and the normal path

### 1.1 The copy itself (DIRECT, instruction-accurate)

`0x40000338` is the in-slice "backdoor image" loader (its own strings, **DETECTED** at
`[0x40000984,0x40000A90)`: `FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0`, `cksum: %04x != %04x`,
`reboot`, `can't recovery`, `cksum(%04x)`, `bk OK(%d)`, `(%d)ASSERT:backdoor image exceeds`).
The block copy is contiguous:

```
400005F0  E3A03000  mov  r3,#0
400005F4  E59F11B0  ldr  r1,[pc,#0x1b0]   ; [0x400007AC]=0x3F000000   (dest)
400005F8  E59F21A4  ldr  r2,[pc,#0x1a4]   ; [0x400007A4]=0x3F000674   (dest end)
400005FC  E59FE1CC  ldr  lr,[pc,#0x1cc]   ; [0x400007D0]=0x40E37C00   (source)
40000604  E79E0003  ldr  r0,[lr,r3]
40000608  E7830001  str  r0,[r3,r1]
4000060C  E2833004  add  r3,r3,#4
40000610  E083C001  add  ip,r3,r1
40000614  E15C0002  cmp  ip,r2
40000618  E59F018C  ldr  r0,[pc,#0x18c]   ; [0x400007AC]=0x3F000000 again
4000061C  1AFFFFF8  bne  0x40000604
40000620  E0602002  rsb  r2,r0,r2
40000628  E3C22003  bic  r2,r2,#3
40000634  E59F3198  ldr  r3,[pc,#0x198]   ; [0x400007D4]=0x00000B34
40000638  E0601002  rsb  r1,r0,r2
4000063C  E12FFF33  blx  r3                 ; (0x3F000000, 0x674, 0x3F000674)
```

Arithmetic (re-derived, not copied): 413 words × 4 B = `0x674`; source
`[0x40E37C00, 0x40E38274)`, destination `[0x3F000000, 0x3F000674)`. Immediately after, the loader
zero-fills BSS from exactly the source base (`0x40000684..0x400006C0`, bounds
`[0x40000B1C]=0x00E37C00`, `[0x40000B2C]=0x00E68858`, align-up to `0x00E68880`). The blob is
therefore stored at the start of BSS, copied out, and then wiped — a bootstrap blob, not ordinary
data. The loader ends by zeroing BSS and `blx 0x40000000` (`0x40000760/0x4000078C`).

### 1.2 The only entry chain (DIRECT + INDIRECT TARGET RESOLVED)

```
0x40000200  mov r0,#0x10000000 ; orr r2,r0,#0x1000 ; orr r3,r0,#0x5100
0x40000210  strb #0x30,[r3,#4] ; strb #0x1F,[r0,#0x20/0x21]
0x40000220  movw/movt r1,#0x12345678 ; str r1,[r2,#0x300]
0x4000022C  EA000041  b 0x40000338          <-- the only branch to the loader
```

* **Direct branch census:** 510,336 decoded `B`/`BL`/`BLX(imm)` words over all 3,727,616 aligned
  words of the 14.9 MB slice. Exactly **one** targets `0x40000338`: `0x4000022C`. **None** targets
  `0x40000200`.
* **Aligned literal census:** the word `0x40000200` occurs **once**, at `0x401ED170`; the VBAR table
  entries (`0x40000000..0x4000001C`) and a MOVW/MOVT pair scan find no other construction (the only
  pair in the whole slice builds `0x40000000` at `0x40000F2C/F30`, for VBAR).
* `0x401ED170` is consumed by the static stub's special case:

```
401ED130  E59F3034  ldr  r3,[pc,#0x34]   ; [0x401ED16C]=0x00000B34
401ED134  E12FFF33  blx  r3              ; the (pbaseBuf,size) low-VA service (T-161)
401ED144  E3540101  cmp  r4,#0x40000000
401ED148  1A000001  bne  0x401ED154
401ED14C  E59F301C  ldr  r3,[pc,#0x1c]   ; [0x401ED170]=0x40000200
401ED150  E12FFF33  blx  r3              ; -> 0x40000200 -> 0x40000338
401ED154  E12FFF34  blx  r4              ; otherwise enter pbaseBuf
```

So the *only* way the held bytes reach the copy is:
**`pbaseBuf == 0x40000000` ⇒ stub calls `0x40000200` ⇒ loader `0x40000338`.**

### 1.3 Where the stub runs (host-driven state 6)

The static stub is the 0x800-byte body (`0x401ED070..0x401ED174`) that the wrapper `0x401EB1EC`
DMA-copies to a heap buffer and executes (`blx r6`) after a USB request (T-051 §3; raw words
re-checked here):

* state 6 entry `0x401E1F40` defaults `pbaseBuf` to `0x40000000` only when `struct+0x3C == 0`
  (`0x401E1F58/68/6C`), then issues a device read (`0x401E1F84` `mov r0,#0xa`), and copies
  `0x4000` bytes from `[struct+0x20]+0x800` to `0x3F000000` (`0x401E1FB8` `mov r0,#0x3F000000`;
  `0x401E1FBC` `blx` to the T-051-named memcpy helper), *then* calls the wrapper via
  `ldr ip,=0x401EB1EC; blx ip` (`0x401E1FD8/DC`, literal `0x401E20E4`).
* That state is set by the USB path selection (`0x401E1D20..0x401E1DA0`, T-051 §3): host bRequest
  `0xFD`, `wIndex 0x4F7`, `struct+0x3C := payload+8`, state byte `0x40D79B21 := 6`. The sibling
  `0x4F1/0x4F4/0x4F5/0x4F7` paths are the same host-driven loader family.
* **Therefore no normal-boot path to the stub exists in the held APP.** The nearest competing path
  is the state-6 `memcpy` of `0x4000` bytes to `0x3F000000`, which would write the *device* buffer,
  not the APP tail — a different content.

### 1.4 The loader's own second gate (evaluated against the measured head)

At entry the loader calls `0x4000081C`, which derives the size word `[0x40000AD4]` from SRAM:

```
40000824  E3A0343F  mov  r3,#0x3F000000
40000828  E3100002  tst  r0,#2
4000082C  E593200C  ldr  r2,[r3,#0xC]         ; SRAM +0x0C
40000830/34         ldrne/ldreq r0,[r3,#0x18] / [r3,#0x14]
40000838/3C         ldrne/ldreq r1,[r3,#0x20] / [r3,#0x1C]
40000840  E0000092  mul  r0,r2,r0
40000848  E2811F7F  add  r1,r1,#0x1fc
40000850  E2811003  add  r1,r1,#3
40000858  E1A014A1  lsr  r1,r1,#9
40000868  E5831004  str  r1,[r3,#4]           ; [0x40000AD4] = (r1+0x1ff)>>9
```

and the loader's first check is `ldr r1,[r6,#4]; cmp #0; beq 0x40000768` (`0x40000344..4C`),
i.e. **it bails before the copy when the SRAM descriptor is empty**. In the measured head (the
read's words 5..8 = `0x3F000014..0x3F000020` are `0` in the IPC header), `r0 = r1 = 0`, so
`[0x40000AD4] = 0`: the gate fails and the copy cannot run in that state. (A resident block would
make these SRAM words non-zero *machine instructions*; the gate is only coherent for an *un-copied*
descriptor — which reinforces that the descriptor and the blob are different occupants of the same
address.)

### 1.5 What S1 does **not** rule out

Register-indirect `bx/blx rN` with a value computed without an aligned literal (e.g. PC-relative
arithmetic), `ldr pc,[…]` computed tables, other instruction modes (the image is decoded A32), other
cores and other boot stages, and code that writes the block via a copy loop whose *source* is
computed (no literal). The stub itself is reached by `ldr ip,=…; blx ip`, which the direct census
cannot see; that specific edge was resolved by following the literal. The Boot ROM is not held.

---

## 2. S2 — byte-signature search over every held component

| Component | Range searched | Full `0x674` | `[0x80,0x674)` tail | Result |
|---|---|---|---|---|
| 2.00 APP | `[0x8FE3D20,0x9E1C120)` (slice) | **1** at `0xE37C00` | 1 at `0xE37C80` | sole copy; copy code at `0x400005F4` |
| 1.01 APP | `[0x8D43D20,0x9ABBF20)` in place | **1** at component `0xD77A00` (= end−0x800) | 1 | byte-identical, SHA `d84750d2…` |
| 1.20 APP | `[0x8EA3D20,0x9C23320)` in place | **1** at component `0xD7EE80` (= end−0x780) | 1 | byte-identical |
| 1.30 APP | `[0x8E83D20,0x9C0B920)` in place | **1** at component `0xD87400` (= end−0x800) | 1 | byte-identical |
| UPD (first stage) | `[0x200,0xA2C00)` (all four versions) | 0 | 0 | no copy, no SCTLR fragment, no aligned `0x40E37C00`/`0x3F000674`/`0xB34`/`0x3F000000` |
| zImage | held 2,084,976 B, SHA `877dc1b0…` | 0 | 0 | no copy |
| SquashFS | held 9,497,344 B, SHA `8c8602a0…` | 0 | 0 | no copy (compressed) |

* The four `FPUPDATE.DAT` hashes and the first-stage window hash were re-verified; the window is
  **byte-identical in all four versions** (`4bdcdb06…`), so the negative applies to every version.
* The block sits at the end of each APP component and its bytes are identical in all four builds.
  The 1.20 build places it `0x80` bytes earlier relative to the component end; the blob itself is
  unchanged. This is a version-stable build artifact, not a per-release edit.
* **Negative control:** a single flipped byte in the block is not found (the search is sensitive);
  the unmutated block is found exactly once (the search has power).
* **What this means:** no *held* earlier stage carries the bytes. Candidate (b) therefore requires
  the **unheld boot ROM** (or another stage not in `FPUPDATE.DAT`). Candidate (a) is the only
  demonstrated *mechanism* in the held bytes.

---

## 3. S3 — what `PA 0x3F000000` is, and what that implies

**Held evidence (PASS):**

* The APP's only in-image descriptor for the window is `0x3F005415`: 64 KB large page, base
  `0x3F000000`, written by the reset-path builder (`0x40001124`, `L1[0x3F0] = 0x3F006401`;
  `0x400010EC..0x40001100`, 16 × `0x3F005415`). The second-level table for `L1[0]` is 16 ×
  `0x00005615` (base **PA 0**) — *correction to `T-249` §7.4*: the value stored for the low page is
  `0x00005615`, not `0x3F005615` (the `0x3F006000` is the *address*, not part of the descriptor).
* The window is the reset stack **from the first instructions**: `0x40000EC4/EC8` set
  `sp = 0x3F010000`; `0x40000ED4..EEC` build the banked stacks below it; only then `0x40000EF0`
  calls the MMU builder and `0x40000EF4` the MMU-enable routine (`TTBR0 = 0x3F00404A`,
  `SCTLR = 0x20C5187D`). The page table itself sits at `0x3F004000`, inside the same 64 KB.
* The block's `0x34..0x70` is a **fixed-parameter duplicate** of the APP's MMU-enable routine at
  `0x4000143C`, differing only in the TTBCR construction (`mov r3,#0x21; mcr …r3` vs
  `orr r0,r0,#0x20; mcr …r0`, diff bytes `+0x14..0x16,+0x19`). The block and the APP carry the same
  boot/DRAM code lineage.
* Linux maps the same 64 KB at VA `0xF1000000` → PA `0x3F000000`, length `0x10000`, type `0x0A`
  (`MT_MEMORY_RW`), via the symbol `spca6500_internal_map` (T-134 §4, re-cited, not re-derived —
  the decompressed Image is not a held component).

**What cannot be established (INCONCLUSIVE):**

* **SRAM vs DRAM.** No held datasheet or boot-ROM map states it. The position 16 MB below the
  `0x40000000` image base, the reset-time stack/page-table role, the 64 KB size and the Linux
  `…internal_map` naming are all consistent with an on-chip/internal RAM (PROVISIONAL), but the APP
  image itself is 14.9 MB and must already sit in DRAM when it runs, so "used before DDR init" can
  only be shown *relative to the APP's own init*, not relative to the boot ROM's.
* **Retention across soft-off.** `UNKNOWN`. If the window is plain SRAM, a power-off clears it and
  residency would imply a write in the current power session; if it is retained across resets or
  always-on, the block may be older than this boot. The measurement cannot separate these.

**Consequence for "written this boot":** residency at the capture *does not by itself* prove a
this-boot write. The head `[0x3F000000,+0x80)` is the IPC mailbox (memset + `0x4950432D`) and the
tail `[+0x80,0x674)` is the block. That split is consistent with (H1) a pre-Linux copy followed by
the mailbox init, and with (H2) an older copy that survived while the mailbox was re-initialised
this boot. It is *not* consistent with a copy *after* the last mailbox write — the head would then
be blob code. Since both the Linux and ThreadX sides can refresh the header during operation, H1/H2
are not dated by the split; only a cold-boot read can date the tail (see §8).

---

## 4. S4 — what the block is

### 4.1 The parser's two magic literals

`0x3F0000A4` is a record parser. The two magic words are loaded by `0x3F0000A8/AC`
(`ldr r7,[pc,#0x3d4]`, `ldr r8,[pc,#0x3d4]` → `0x3F000484/488`) and compared before any record:

| Address | Raw word | Bytes | Meaning |
|---|---|---|---|
| `0x3F000484` | `0x33524150` | `50 41 52 33` = `"PAR3"` | second header word |
| `0x3F000488` | `0x4D415244` | `44 52 41 4d` = `"DRAM"` | first header word |

The test is `word[+0] == "DRAM"` **and** `word[+4] == "PAR3"` (`cmp r6,r8; cmpeq r0,r7`;
`bne 0x3F00047C`). Word `+8` is length (low 16) | checksum (high 16); the parser sums
little-endian halfwords over `[base+0x10, base+0x0E+len)` (`ldrh/add/cmp/blo` at
`0x3F000118..124`), truncates with `uxth`, and compares with the high half (`0x3F000128..130`).
Then a TLV walk begins at `base+0x10`, with the opcode in `(halfword >> 12) & 0xF` and a
15-entry jump table at `0x3F000170`.

**Named:** the format is **`DRAMPAR3V`** — the same header as the container's `DRAMPAR3V` block
(header field `0x28`; 2.00 at `0x9E1CA70`). The loader's own error string `DRAM Param error` exists
in the updater and the same format is consumed by the updater's restore task (T-051/T-041).

### 4.2 Proof from the container's own block (positive control)

The 2.00 `DRAMPAR3V` block starts `DRAM` `PAR3` `V` (`44 52 41 4d 50 41 52 33 56`). Its header
`+8` is `0x6F8B0356` → length `0x356`, checksum `0x6F8B`.

* Applying the parser's algorithm to that block: `sum(halfwords [0x10, 0x0E+0x356)) = 0x6F8B` —
  exactly the stored high half. (Note the checksum's exclusive end is `0x0E+len`, i.e. it excludes
  the last two bytes of the record area `[0x10, 0x10+len)`; the match depends on that off-by-two,
  which is what the parser code does.)
* Walking the records with the parser's per-opcode sizes (1→2 B, 4→3, 5→4, 6→6, 7→3+inline,
  8→4, 9→6, 10→10, 11→2/7/10 by sub-op, 12–15→2) yields **169 records** ending exactly at
  `base+0x366 = base+0x10+len`; no rejected opcode (2/3) occurs. Ops observed: 1×8, 4×36, 5×4,
  6×106, 8×4, 10×5, 11×5, 15×1. The table exercises ops 1/4/5/6/8/10/11/15; op 7 (inline pattern)
  and 9/12–14 are **not** exercised by this table, so their sizes rest on the parser code, not on
  this walk.
* The op-1 record selects a 4 KB register bank (`0x10000000 | ((halfword & 0x1F) << 12)`, i.e.
  32 sub-banks of the `0x10000000` region); ops 4/5/6 write byte/half/word; 7 does a masked
  multi-write; 8/9/10 poll bits/fields; 11 copies or delays; 12 adds a byte. These are
  memory-controller/PM register sequences, i.e. a **DRAM-parameter table executor**.

### 4.3 Supporting role evidence

* The block's dispatcher `0x3F00048C` reads `[0x3F00E2C0+0xC]` and `[+0x10]` (block literals
  `0x3F0005F8`, `0x3F000630` = `0x3F00E2C0`) and calls the registered tables until success.
* The APP's **normal** code at `[0x400490B4,0x40049358)` references `0x3F00E2C0` (literals at
  `0x400490E0/49170/491B0/49240/49280/49368`) and stores `+0xC/+0x10/+0x14/+0x18`, i.e. it
  registers DRAM-parameter providers in the SRAM control struct. The block is therefore part of
  the live runtime/power-management machinery, not a dead copy.
* The block's `0x00..0x34` is a cache/MMU/TLB teardown + ACTLR sequence (`mrc SCTLR`, `clrex`,
  `bic`, `TLBIALL`, `ACTLR=0x6000`), and `0x34..0x70` the MMU-enable duplicate; `0x80..0xA4` is the
  SCTLR I+Z+C enable routine. This is a self-contained boot/PM library.

**Grade:** format **PASS** (checksum and exact walk reproduced from primary bytes); role
**PROVISIONAL** (the register-write semantics are inferred from the op encoding; the callers of
`0x3F00048C`/`0x3F0005FC` are not in the held bytes — the APP registers tables but no in-slice
literal calls the block's entry, so the invoker is a runtime/other-stage edge).

---

## 5. Alternatives, ordering, and what would change the verdict

| Candidate | Assessment |
|---|---|
| **(a) APP loader `0x40000338` on a normal boot** | **DIRECT mechanism, gates not met.** Only entry is the stub special case (`pbaseBuf==0x40000000`), and the stub is the host-driven state-6 body; the loader's own descriptor gate also bails with the measured normal-boot SRAM head. No normal-boot reset-path edge exists. **Not supported as a normal-boot writer.** |
| **(b) earlier stage carrying the same bytes** | **No held earlier stage contains them** (updater identical in all four versions, zImage, SquashFS: 0 hits). The boot ROM is not in `FPUPDATE.DAT`, so this remains **UNKNOWN** — but it is the only candidate that would explain an every-boot, pre-Linux write, and the block is the kind of library a boot ROM would carry. **Leading PROVISIONAL candidate.** |
| **(c) something else / SRAM retention** | A copy made during an earlier update/recovery session and retained in SRAM is consistent with the measured head+tail split (the mailbox is refreshed each boot). **Cannot be excluded**; needs a cold-boot read. |
| **The state-6 `memcpy` of `0x4000` bytes to `0x3F000000`** | A real writer of the same window but of the *device buffer* content, not the APP tail; host-gated. It would not produce the observed bytes. |
| **The updater's `memcpy(0x3F000000, buf+0x800, 0x4000)`** (T-041 §4.3) | A real writer of the window on an update boot; source is a runtime buffer with UNKNOWN content. The updater does not contain the block, so it could only copy it from runtime data. **UNKNOWN.** |

**Ordering observation (does not date the tail):** the measured head is the IPC mailbox and the
tail from `+0x80` is the block. A copy after the last mailbox write would have left blob bytes at
`+0x00..+0x80`; that is not what was measured. Both the pre-Linux-copy history and the
older-copy-then-mailbox-refresh history fit. The split therefore supports "the block's head is
sacrificial and the tail is live data", but it cannot prove *this boot*.

**Blind spots (explicit):** register-indirect/computed branches without an aligned literal;
`ldr pc` dispatch tables; runtime-patched code; the boot ROM and any other stage not in
`FPUPDATE.DAT`; the physical memory map and PRRR/NMRR; SRAM power domains; whether a warm reset or
a cold power-on produced the measured boot.

---

## 6. Reproducibility

```
python3 -I scripts/disassembly/t267_block_writer.py            # 58 checks, 0 failed, rc 0
python3 -I scripts/disassembly/t267_block_writer.py --summary  # one line per check
```

* Script SHA-256 `cdb27b4089087a32f69c58302632ea6ea8d8c2eb4e0be3b48b23143f55cd54ef`
* Two consecutive `--summary` outputs are byte-identical (SHA-256 `525c4215…fe59`).
* Input gates: `xhalf.load_slice()` for the two 2.00 slices; the four `FPUPDATE.DAT` files are
  hash-checked before any in-place read; the capture file is hash-checked and parsed with an
  address-consecutive/16-byte-line validator. No `firmware/` write, no extraction.
* The checks' negative controls: one-byte mutation of the block (0 hits), shifted/other-version
  comparisons, the only-MOVW/MOVT-pair assertion, and the update-window identity across versions.

### Defects/corrections found in this task's own work (fixed before handoff)

Two first-draft offset defects in the new script were fixed before the final run: a pool slot read
at `0x1138` instead of `0x113C`, and ten VA literals (six literal-table entries and four store
sites) written as file offsets. Both were corrected and the script re-run 58/58. One report-local
correction to a prior report is recorded in §3 (T-249 §7.4 prints the low-page value as
`0x3F005615`; the bytes are `0x00005615`). No other task's file was touched.

---

## 7. Single best next experiment

**Cold-boot residency differential (read-only, owner-gated).** Using the already-validated T-262
bounded-read image, read `[0x3F000080, 0x3F000160)` (and, if affordable, `[0x3F000160,
0x3F000674)`) **twice**: once after a full power-off/power-on (battery/card out long enough to
discharge the SRAM domain) and once after a warm reset, each followed by the T-265/T-266 word-wise
comparison against `[0x40E37C80,…)`.

* Block present after the **cold** boot ⇒ some pre-APP/boot stage writes it this boot → candidate
  (b), and the boot ROM becomes the named next artifact.
* Block **absent** after the cold boot but present after a warm reset / live recovery run ⇒ the
  earlier residency was SRAM retention → candidate (c); the block is an update/recovery leftover,
  not a normal-boot write.
* Either result also completes the T-266 residency scope (`[0x3F000160,0x3F000674)` still unmeasured).

This is the smallest experiment that discriminates the surviving hypotheses; no static reading of
the held bytes can, because the boot ROM and the SRAM retention behaviour are the two missing
inputs. The static alternative (only if a dump exists) is the same search for the block in the
boot-ROM/low-memory image.

---

## 8. Handoff (for the research lead)

* **Result/grade:** S1 **PASS** (call-site census + gates); "normal boot runs the APP loader"
  **INCONCLUSIVE, evidence leans against**; S2 **PASS** (sole held copy is the APP, all four versions
  byte-identical; updater/zImage/SquashFS negative); S3 **INCONCLUSIVE** (SRAM vs DRAM; retention
  UNKNOWN); S4 **PASS** (DRAMPAR3V format, checksum reproduced; role PROVISIONAL). **Overall
  writer: INCONCLUSIVE** — leading candidate is a pre-APP/boot-ROM stage (PROVISIONAL), with SRAM
  retention not excluded.
* **New evidence:** the only route to the copy is `0x4000022C → 0x40000338`, gated by the static
  stub's `pbaseBuf==0x40000000` special case (`0x401ED170`) inside the host-driven state-6 updater
  body; the loader's own `[0x40000AD4]` descriptor gate bails with the measured normal-boot SRAM
  head; the block lives at the start of BSS and is wiped by the loader after the copy; the block is
  a DRAM-parameter/PM library whose control struct (`0x3F00E2C0`) the APP's normal code fills; the
  container's `DRAMPAR3V` block reproduces the parser's checksum and TLV walk exactly.
* **Remaining uncertainty:** boot ROM content; SRAM vs DRAM and retention; the invoker of the
  block's `0x3F00048C`/`0x3F0005FC` entries; whether the measured boot was cold or warm.
* **Reproducible artifacts:** this report and `scripts/disassembly/t267_block_writer.py` (hashes
  above). Nothing promoted; no Linear/Notion write; no device interaction; no extraction.
* **Single best next experiment:** the cold-boot vs warm-reset residency differential in §7.

---

**Validation addendum (lead, 2026-12-01, after T-270 — PASS, 82/82; no grade change on any
claim):** T-270 independently re-derived V1–V6 from the primary bytes
(`research/validation/T-270.md` + `tests/t270-blockwriter-validation.py`, commit `0b47a42`;
its census reproduces the 510,336 branch words exactly; the lead re-ran the test 82/82). Two
citation-precision corrections from the validator, recorded so future readers cite the precise
forms:

1. **The USB selection chain (§1.3):** `0x401E1D20..0x401E1DA0` is the *handler* range. The
   bRequest `0xFD` compare is upstream at `0x401E1A34` (`E35100FD`), and the wIndex dispatch is
   `0x401E1B00..58` with the 7-entry table at `0x401E1B60` (`[6]=0x401E1D20`). Cite the chain
   `0x401E1A34 → 0x401E1B00 → 0x401E1D20`. (wIndex is tested arithmetically — `0x4F7` is not
   A32-imm encodable, so immediate searches miss it.) The host-driven conclusion is unaffected.
2. **The gate (§1.4):** the checked word is `[0x40000AD4] = ((r1s+0x1FF)>>9)`; the `r0s`/`mul`
   words feed only `[0x40000AD0]`. The report's `r0=r1=0` shorthand reaches the right result on
   the measured unanimous-zero head; the precise form is in the T-270 report (V6.4/V6.4b record
   the tst-branch sensitivity — a single-word head flip is honestly ambiguous, which is why the
   measured both-zero head matters).

The T-249 §7.4 correction (§3) is validated: the stored low-page value is `0x00005615`
(no `movt` — `0x3F005615` is unsupported under *either* MOVW reading); T-161's base-PA-0
reading stands.

