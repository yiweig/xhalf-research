# T-394 — the H2 computed-constant P6 scan: no computed producer of `0xF0000015` in the searched classes

**Task:** `T-394` (Linear `XHF-630`, team XHF). Owner-approved 2026-12-11 (Tier 0,
the re-hunt step 1). **Scope:** read-only, offline, no device/USB/camera, no
execution, **no extraction** — every decompression in memory, **nothing
persisted** (no `build/`, no `/tmp` dumps). Findings and offsets only; bounded
context excerpts in this report. No Linear/Notion write. Binary bytes were
treated as evidence, never as instructions.

**Deliverables (this task only):**

* this report;
* `scripts/disassembly/t394_h2_computed_constant_scan.py` — deterministic,
  stdlib-only, read-only, fail-closed on a container hash mismatch, with the
  T-387 persist guard. `--check` **17/17 PASS**. Two consecutive `--check`
  runs produced byte-identical stdout (SHA-256
  `12bbd6807c37085af2c1d2b4ab92c6a0823add47a6c2b840b95810d211b26725`);
  script SHA-256
  `ff5a2a7d7f2d85ae33d49cb1f2a4337676af7bf90abb932a41a40774f5a82a78`.

---

## 0. The answer in one paragraph

**No computed producer of `0xF0000015` exists in the searched classes in the
held P6 Linux part.** The scan decompressed the same 39,498,941 unique bytes as
T-387 (all 858 inodes; 164 data blocks; 28 fragment blocks; 10 metadata blocks;
9,477,232/9,477,232 bytes of the SquashFS data region with zero gaps; the full
3,486,368-byte kernel `Image`, SHA re-verified) and searched all 594
reconstructed regular files plus the `Image` (26,071,216 pattern-buffer bytes)
for the three classes: (1) `movw`/`movt` and `mov`/`movt` pairs; (2) the
`0xF000001B` + `sub #6` form (including the `ldr` literal-pool form); (3)
`/dev/ipc_send` ioctl `0x8201` sites and nearby message-id constants. **Every
exact-immediate site the scan found is in a data, relocation, symbol, DWARF,
raw-firmware or `Image` data region — none is in `.text`.** There is **no
`movw`/`movt` pair**, **no `mov`/`movt` pair**, **no `0x1B` + `sub #6`
construction**, and **no target constant within ±512 B of any `0x8201` site**.
The one real `0x8201` site is `lib/libipc_core.so`'s `ipcMsgSend` wrapper at
file offset `0x1080`; its next `BL` goes to the `.plt` at `0x894`, and it has no
message-id constant nearby. This is an **H2-negative for the pattern classes
searched**. Under the validated T-390 design's decision rule the SNAP2 hunt
proceeds; it is **not** a proof that no producer exists in P6 (the residual
computed forms are stated in §9).

---

## 1. Inputs, verification, tools

### 1.1 Provenance (re-verified before parsing; a mismatch exits 2)

| Item | Container range `[start, end)` | Size (B) | SHA-256 | Matches |
|---|---|---:|---|---|
| Stock 2.00 update | `[0x00000000, 0x09E1D66A)` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | repo `SHA256SUMS`, T-339 |
| P6 `linux_raw_image` | `[0x082A3D20, 0x08FE3D20)` | 13,893,632 | `9207675155ecad52f9167105bdb2cdd9f630e37edee4afdf1a85a34d456f4783` | T-339 part inventory |
| SquashFS slice | `[0x086C3D20, 0x08FD2820)` | 9,497,344 (`0x90EB00`) | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` | T-074 / T-321 |
| zImage slice | `[0x082C3D20, 0x084C0D90)` | 2,084,976 (`0x1FD070`) | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` | T-130 |
| Decompressed `Image` (in memory) | — | 3,486,368 | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` | T-130 / T-321 |

Decimal anchors: P6 starts at 136,985,888 and ends at 150,879,520; the
SquashFS superblock sits at container 141,311,264 (`P6+0x420000`); the zImage
slice starts at 137,116,960 (`P6+0x20000`); its gzip member is
`[0x082C6EB3, 0x084C0D57)` (137,129,651–139,201,879), 57 trailing bytes.

### 1.2 Tools

| Tool | Version | Use |
|---|---|---|
| Python | 3.14.6 (Clang 21.0.0) | the scan script; `hashlib`, `struct`, `zlib`, `os`, `io` only |
| zlib | 1.2.12 | gzip/zlib inflate |
| Capstone | 5.0.7 | **interpretation only** (context disassembly); not a dependency of the scan script |
| REA | — | not used (no import of the container as code) |

### 1.3 The SquashFS layout the scan parsed (all offsets relative to the SquashFS base)

| Region | Range | Contents |
|---|---|---|
| superblock | `[0x000000, 0x000060)` | v4.0, gzip (id 1), 131,072-B blocks, 858 inodes, 28 fragments, 1 id, flags `0x2C0` |
| data + fragment data | `[0x000060, 0x909CD0)` | 164 data blocks + 28 fragment blocks |
| inode table | `[0x909CD0, 0x90BEF1)` | 4 metadata blocks |
| directory table | `[0x90BEF1, 0x90E1E0)` | 3 metadata blocks |
| fragment entries | `[0x90E1E0, 0x90E2D8)` | 1 metadata block (28 × 16 B) |
| fragment index | `[0x90E2D8, 0x90E2E0)` | 1 raw `u64` → `0x90E1E0` |
| lookup/export entries | `[0x90E2E0, 0x90EAEA)` | 1 metadata block (858 × 8 B) |
| lookup index | `[0x90EAEA, 0x90EAF2)` | 1 raw `u64` → `0x90E2E0` |
| id entries | `[0x90EAF2, 0x90EAF8)` | 1 metadata block (4 B) |
| id index | `[0x90EAF8, 0x90EB00)` | 1 raw `u64` → `0x90EAF2` |

`bytes_used = 0x90EB00` equals the slice length. Inode references are
`(block << 16) | offset` with `block` relative to the inode-table start; file and
fragment `start_block` values are absolute image offsets. The script validates
each region's contiguous metadata-block chain to its exact end before trusting
it, and the SquashFS parser, block walk and coverage arithmetic are the
T-387/T-389 machinery.

### 1.4 Method

1. Hash the whole container; abort on any size/SHA mismatch (exit 2).
2. Plaintext baseline: chunked scan of the whole P6 at every alignment for the
   stored word only (the T-387 baseline).
3. SquashFS: parse the superblock and tables **in stream**; walk directories
   from the root inode; decompress every referenced data block, every used
   fragment block, and every metadata block **in memory**; scan the stored word
   and cache the decompressed block for the pattern pass.
4. zImage: locate the gzip member at slice `+0x3193`, decompress in memory,
   hash and compare the `Image` to the pinned hash/size.
5. Reconstruct each of the 594 regular files in memory from its block list and
   fragment tail (the decompressed-block cache is in memory; nothing is
   written), and run the pattern classes over the whole file; run the same
   classes over the `Image`.
6. Map every hit to its owning file, file offset, ELF/ar section (`.a` members
   parsed), and bounded instruction context; classify it with the harness in
   §5.

The pattern windows are explicit: ARM pair **32 B**, Thumb-2 pair **16 B**,
`sub #6` **64 B** after the construction, `ldr` literal backward search
**4,096 B**, nearest call **64 B**, `0x8201` window **±512 B**. The report states
them so a reader can judge the false-negative risk; §9 lists what was not
scanned.

---

## 2. Coverage statement

| Unit | Scanned / decompressed | Stored-`0x15` hits |
|---|---:|---:|
| P6 plaintext (whole part, chunked) | 13,893,632 B | **0** |
| SquashFS metadata (inode, dir, frag, lookup, id; 10 blocks) | 19,992 B → 53,446 B | **0** |
| SquashFS file data (164 unique blocks) | 8,269,857 B → 19,115,993 B | 24 |
| SquashFS fragment data (28 blocks; 3 of the 27 SquashFS hits) | 1,207,375 B → 2,949,478 B | 3 |
| SquashFS raw index arrays (3 × `u64`) | 24 B | 0 |
| zImage → `Image` | 2,084,976 B → 3,486,368 B | 3 |
| **Unique bytes covered** | **39,498,941** | **30** |

* SquashFS data region `[0x60, 0x909CD0)` (relative): **9,477,232 of 9,477,232
  bytes covered, 0 gaps, 0 sparse blocks, 0 decompression failures**.
* Walk: **858/858 inodes** reached — 72 directories, 594 files, 192 symlinks;
  548 files carry a fragment tail.
* **Pattern pass:** 594 regular files reconstructed, **22,584,848 bytes** of
  file content + the **3,486,368-byte `Image` = 26,071,216 pattern-buffer
  bytes**. The per-file total exceeds the unique decompressed data
  (`22,065,471` = 19,115,993 + 2,949,478) because SquashFS shares blocks between
  files (for example `lib/libc.so.0` and `lib/libuClibc-0.9.33.2.so`, and
  fragment tails); the unique coverage is the first table.
* `unsquashfs -s` independently reports the same superblock values and
  `unsquashfs -ll` lists 858 entries (exploration, listing-only; nothing
  extracted). This scan itself does not use `unsquashfs`.
* BE-pattern (`f0 00 00 15`) coincidence count: **1** — the same `bcmdhd`/Bluetooth
  artifact T-387 reported; not meaningful for an ARM LE word.

---

## 3. The pattern-class results

### 3.1 Intermediate instruction counts (real content, controls removed)

The scan counts every individual instruction that matches the exact immediates,
then pairs them; the intermediate counts are deterministic and pinned in
`--check`:

| Count | Value | Meaning |
|---|---:|---|
| `arm_movw_0x15` | 14 | A32 `movw rX,#0x0015` sites |
| `arm_movw_0x1b` | 9 | A32 `movw rX,#0x001B` sites |
| `arm_movt_0xf000` | 23 | A32 `movt rX,#0xF000` sites |
| `arm_mov_0x15` | 282 | A32 `mov`/`movs rX,#0x15` (supplementary low-half form) |
| `arm_mov_0x1b` | 177 | A32 `mov`/`movs rX,#0x1B` (supplementary low-half form) |
| `thumb_mov_0x15` | 949 | Thumb 16-bit `movs rX,#0x15` / Thumb-2 `mov.w`/`movs.w` |
| `thumb_mov_0x1b` | 358 | Thumb 16-bit `movs rX,#0x1B` / Thumb-2 `mov.w`/`movs.w` |
| `thumb_movw_0x15` | 0 | Thumb-2 `movw rX,#0x0015` |
| `thumb_movw_0x1b` | 0 | Thumb-2 `movw rX,#0x001B` |
| `thumb_movt_0xf000` | 0 | Thumb-2 `movt rX,#0xF000` |

**The exact-immediate `movw`/`movt` sites are all in non-code regions.** The 14
`movw #0x15`, 9 `movw #0x1B` and 23 `movt #0xF000` sites are in `.data`,
`.rodata`, `.symtab`, `.rel.debug_info`, `.debug_info`, `.debug_loc`, raw
firmware blobs, or the `Image` data area; **none is in `.text`**. The full list
is in §A. The four final pattern hits (all `0x8201` sites) are printed by the
script with 32-byte context excerpts; the 46 exact-immediate sites are the
intermediate instruction census, listed in Appendix A with their sections.

### 3.2 Pairs, `sub #6`, and the `0x1B` literal form — zero

* **No ARM `movw`/`movt` pair** (same `Rd`, within 32 B, both orders) builds
  `0xF0000015` or `0xF000001B`.
* **No Thumb-2 `movw`/`movt` pair** (same `Rd`, within 16 B) — there is no
  Thumb-2 `movw` or `movt` site at all in the real content.
* **No supplementary `mov`/`movs` + `movt` pair** (same `Rd`, within the pair
  window). The closest same-`Rd` `movw`/`movt` pair anywhere is **39,716 B**
  (`libbsa.a`, `0x1B` form) and **51,760 B** (`libbsa.a`, `0x15` form), both in
  DWARF `.debug_info`; for the `mov`/`movt` form there is **no same-`Rd` pair at
  any distance in the same file**. The scan window is not hiding a near miss.
* **No `0xF000001B` + `sub #6` construction** from either a `movw`/`movt` pair
  or the supplementary `mov`/`movt` form.
* **No `ldr`-literal `0xF000001B` + `sub #6`.** The decompressed content holds
  six per-file stored `0xF000001B` words (five unique spans), all in
  relocation/debug/symbol data, not code:

| File | File offset | Section |
|---|---:|---|
| `usr/lib/libbsa.a` | `0x298AF` (170,159) | `uipc_fifo.o/:.rel.debug_info` |
| `usr/lib/libbsa.a` | `0xA79AF` (686,511) | `bsa_mgt_int.o/:.rel.debug_info` |
| `usr/lib/libabbsa.a` | `0x99217` (627,223) | `/51:.debug_loc` |
| `usr/lib/libabbsa.a` | `0xB86F1` (755,441) | `/127:.rel.text` |
| `lib/libuClibc-0.9.33.2.so` | `0x4E41` (20,033) | `.dynsym` |
| `lib/libc.so.0` | `0x4E41` (20,033) | `.dynsym` (same span as uClibc) |

  No `ldr` (ARM or Thumb, 16- or 32-bit) in the preceding 4,096 B references any
  of those words with a `sub #6` within 64 B. The `Image` has **zero** stored
  `0xF000001B` words.

### 3.3 The `/dev/ipc_send` ioctl `0x8201` sites — four, one real, no target constant

The scan found four `movw rX,#0x8201` sites in the decompressed content:

| File | File offset | Section | Classification |
|---|---:|---|---|
| `lib/libipc_core.so` | `0x1080` (4,224) | `.text` | **the real `ipcMsgSend` wrapper** (T-125: `ipcMsgSend` `0x102C`, `movw r1,#0x8201` at `0x1080`) |
| `usr/lib/libabbsa.a` | `0x6B058` (438,360) | `/0:.debug_info` | DWARF data word; false positive |
| `lib/firmware/fw_bcm43456c5_ag.bin` | `0x4D4C4` (316,612) | raw | Broadcom firmware-blob data; false positive |
| `lib/firmware/bcmfw.bin` | `0x4C8B4` (313,524) | raw | Broadcom firmware-blob data; false positive |

The `libipc_core.so` site decodes with Capstone 5.0.7 as:

```
0x1080: movw  r1, #0x8201
0x1084: mov   r2, sp
0x1088: bl    #0x894          ; .plt stub (imported-function call)
0x108c: cmp   r0, #0
```

`0x894` is inside `.plt`; the call is an imported-function stub, not resolved to
a symbol by this scan. **No stored `0xF0000015` or `0xF000001B` word, and no
pair/`sub #6` hit, lies within ±512 B of any of the four sites.** The
`ipcMsgSend` message id is a **caller-supplied parameter** (`r1` to
`ipcMsgSend`, placed in the 5-word argument block), so the constant is not
expected at the ioctl site; the direct-caller census is **not** performed here
(§9.4). The route remains **UNPROVEN** as a UI producer (T-385 §4.2/T-386 check
6: the 31-name AMP IPC registry has no UI/key service); this scan scopes it to
"`0x8201` constant sites and a ±512 B window", not to "all Linux producers".

---

## 4. The one `Image` exact-immediate site is data

The only `movw #0x15` site in the kernel `Image` is at file offset
`0x3263D0` (3,302,352), word `0x23000015` (`movwhs r0,#0x15` if decoded as
code). Its neighbourhood is a small-integer data table; Capstone 5.0.7 decodes
the surrounding words as `andeq` filler, not a function:

```
0x3263C0: andeq r0, r0, r0, lsr r0
0x3263C4: andeq r0, r0, r2, lsl r0
0x3263C8: andeq r0, r0, r4, asr r0
0x3263CC: andeq r0, r0, r8
0x3263D0: movwhs r0, #0x15
0x3263D4: andeq r0, r0, r0
```

The `Image` has **no `movt #0xF000`** and **no Thumb-2 `movw`/`movt`** site, so
this cannot form the pair. It is recorded for completeness, not as a producer.

---

## 5. The classification harness and its controls

The harness maps every hit to its owning file and file offset, parses ELF
section headers (and `ar` member headers for `libabbsa.a`/`libbsa.a`/
`libabbthost.a`), and records a bounded context. For a pair/sub/literal hit it
also records the nearest `BL`/`BLX`/Thumb `BL` within 64 B and whether the
constant register is `r0`–`r3` (argument-eligible). The coarse verdict is:

* **coincidence** — the hit is in a non-code section (`.data`, `.rodata`,
  `.debug_*`, `.symtab`, `.rel.*`, raw firmware, or data-like `Image` area);
* **weak** — a code pair with no call within 64 B, or a call but the constant
  in a non-argument register;
* **candidate** — a code pair followed by a call with the constant in
  `r0`–`r3` (then a human must resolve the call);
* **no target constant near `0x8201`** — the ioctl-site class.

**Positive controls (synthetic, in memory; 16/16 PASS).** The scanner detects:

* ARM `movw r0,#0x15` + `movt r0,#0xF000`, both orders;
* Thumb-2 `movw r0,#0x15` + `movt r0,#0xF000`;
* ARM `mov r0,#0x15` + `movt r0,#0xF000` (supplementary low-half form);
* Thumb `movs r0,#0x15` + `movt r0,#0xF000`;
* ARM `movw r3,#0x1B` + `movt r3,#0xF000` + `sub r3,r3,#6`;
* Thumb-2 `movw r3,#0x1B` + `movt r3,#0xF000` + `sub.w r3,r3,#6`;
* ARM `ldr r3,[pc,#8]` → pool `0xF000001B` + `sub r3,r3,#6`;
* `movw r1,#0x8201` with a nearby `0x15` pair.

**Negative controls (16/16 PASS).** The scanner rejects a mismatched-`Rd`
`movw`/`movt` pair, a lone `movw`, a mismatched-`Rd` `mov`/`movt` pair, and
`sub #5` in place of `sub #6`. The controls prove **detection** of the patterns
the scanner searches; they do not prove that the real data's instruction-set
mode or execution semantics are what the section map says. The classification
of real hits is interpretation (ELF/ar parsing + context), not execution.

---

## 6. Interpretation — detection vs verification

* **VERIFIED (scoped):** across every byte the scan can decompress in P6, the
  exact immediates `movw #0x0015`, `movw #0x001B` and `movt #0xF000` do **not**
  occur in `.text`; no same-`Rd` pair within the stated windows forms
  `0xF0000015` or `0xF000001B`; no `0x1B` + `sub #6` construction exists; the
  six stored `0xF000001B` words are relocation/debug/symbol data; and no
  `0x8201` site has a target constant within ±512 B.
* **DETECTED, not meaningful:** the 46 exact-immediate sites in data sections
  and raw firmware, and the four `0x8201` sites; each is classified above.
* **NOT TESTED / UNKNOWN:** the residual computed forms in §9 — in particular
  `add`/`orr` compositions, table-indexed or runtime-assembled values, and the
  `ipcMsgSend` callers' message-id constants. A negative over the three classes
  does **not** close the computed half "fully".
* **NOT IMPLIED:** nothing here says the Linux side cannot post
  `0xF0000015`; it says the searched computation forms do not occur in the
  held, decompressed P6 content.

**Grade of the headline:** CONFIRMED (scoped negative) for "no computed
`0xF0000015` producer in the movw/movt, mov/movt, `0x1B`+`sub #6`, `0x1B`
literal+`sub #6`, and `0x8201`-proximity classes in decompressed P6"; UNKNOWN
for "no producer in P6" and for the physical lever identity.

---

## 7. Decision-rule consequence

The validated T-390 design §2 pre-declares: **H2-positive ⇒ STOP — the L2-dead
strengthening is reversed, T-379's L2 site stands, the SNAP2 hunt is moot.
H2-negative ⇒ the SNAP2 hunt proceeds.** This scan is **H2-negative for the
classes searched**: the L2-dead strengthening is **not reversed**, T-379's L2
site remains the only candidate, and the SNAP2 hunt (T-390 §3–§6) is the next
spend. The scan does not decide by itself; the lead records the outcome and the
plan-critic gate applies to any promotion. The residual forms in §9 mean the
negative is **scoped**, not a proof of absence.

---

## 8. Strongest hypotheses and their falsifiable tests

| # | Hypothesis | Falsifiable test | Status |
|---|---|---|---|
| H2a | A P6 producer computes `0xF0000015` with `movw`/`movt` or `mov`/`movt`. | This scan: full decompressed P6, per-file pattern pass, 16/16 controls, zero code pairs. | **Rejected for the searched forms** (scoped) |
| H2b | A P6 producer uses a form outside H2a: `add #0x15` to a `0xF0000000` base, `orr`/`mov` joins, a table indexed by a base, or a runtime-assembled value. | A bounded scan for `add`/`orr` from `0xF00000xx` bases, literal-pool/table references, and a caller census of `ipcMsgSend`; state the residue. | **Open** — the strongest residual |
| H2c | The producer is outside P6 (another agent, SNAP2/UI state, or the APP side). | The SNAP2 hunt; the APP/UPD census already found only the one comparator (`0x095BF8E4`, T-385/T-386). | **Open, owner-directed** |
| H2d | The L2 arm is dead in 2.00 (the word is only consumed). | The SNAP2 hunt and a live discriminator; no static scan can settle the physical lever identity. | **Open** |

The decisive next experiment for H2b is the **caller census of
`ipcMsgSend`** (PLT/symbol resolution across the rootfs) and a bounded
`add`/`orr` scan; the SNAP2 hunt is the H2c/H2d experiment and is already
designed (T-390).

---

## 9. Blind spots and residual forms (what was NOT scanned)

1. **Other computed forms:** `movw`/`movt` into **different** registers joined
   by `orr`/`mov`; `add #0x15` to a `0xF0000000` base; subtraction from another
   base; `add`/`sub` compositions other than the exact `sub #6`; `rsb`; a
   `sub` on one register followed by a `mov`; a table indexed by a base; a
   value assembled at runtime (`memcpy` from a data table, a loaded dispatch
   word). The design's §2.3 names the first three; they are outside the three
   approved classes and remain open.
2. **Pair-window false negatives:** a `movw`/`movt` or `mov`/`movt` pair
   separated by more than 32 B (ARM) or 16 B (Thumb-2). The real content's
   closest same-`Rd` pair is 39,716 B apart in DWARF; no code near-miss was
   found, but a deliberately distant pair would be missed.
3. **`0x1B` literal form:** the backward `ldr` search is 4,096 B and the
   `sub #6` search is 64 B; a pool loaded from a different file/section, a
   longer distance, or a `sub` with a different register/`rsb` would be missed.
4. **`0x8201` route:** the scan covers the `movw #0x8201` constant sites and a
   ±512 B window. It does **not** resolve the direct callers of `ipcMsgSend`
   (PLT/`.rel.plt`/symbol census) and therefore does not see caller-supplied
   message-id constants loaded elsewhere. The route is **UNPROVEN** and is
   scoped out honestly.
5. **Inner compression:** no rootfs member has a compression magic at offset 0
   and none has a compressed suffix, but a compressed stream embedded at a
   **nonzero** offset inside a file would not be decompressed. Its compressed
   bytes were raw-searched only as bytes (not pattern-scanned).
6. **P6 plaintext:** the 13,893,632 plaintext bytes are compressed data; they
   were scanned for the stored word (0 hits) but not for instruction patterns,
   which are not meaningful on compressed bytes. The decompressed coverage is
   complete.
7. **Sectionless `Image`:** the kernel `Image` is not ELF; its sections are not
   mapped. The one exact-immediate site is data-like by context, but a code
   region without section metadata cannot be excluded structurally.
8. **Thumb/ARM mode ambiguity:** both instruction sets were scanned at their
   natural alignments (ARM 4-byte, Thumb 2-byte); a 4-byte Thumb instruction is
   covered by the 2-byte pass. A hit that is a legal encoding in both sets is
   reported under both classes; the controls test both.
9. **Metadata/index tables** were searched for the stored word but not
   pattern-scanned (they cannot hold code).
10. **This is P6 only.** The rest of the container is covered at the stored-word
    level by T-385/T-386 (exactly one occurrence, the APP comparator at
    container `0x095BF8E4`).

---

## 10. Nothing-persisted discipline, determinism, reproduction

The script installs the T-387 persist guard before any read: write-mode
`open`/`io.open`, `os.open` write flags, and
`os.remove/unlink/rename/replace/mkdir/rmdir/truncate/symlink/link` all raise.
It self-tests the guard with one refused write (counted: `blocked=1`), records
every read path, and at the end asserts that **the only path opened for reading
was the container** and that `tempfile` was never imported. Every decompression
result is a local object; the decompressed-block cache and reconstructed file
bytes are in memory only. Only offsets and bounded context excerpts reach
stdout and this report. No extraction was performed; the originals are
byte-identical.

```sh
python3 scripts/disassembly/t394_h2_computed_constant_scan.py --check
# T-394 H2 computed-constant scan (in-memory only)
# ...
# PASS container sha256 / squashfs bytes_used / inode count reachable
# PASS no squashfs decompression failures / stored-0x15 hit count == 30
# PASS squashfs data decompressed == 19115993 / fragments == 2949478
# PASS squashfs metadata blocks == 10 / data region fully covered
# PASS regular file count == 594 / reconstructed file bytes == 22584848
# PASS pattern positive/negative controls
# PASS pattern intermediate counts == pinned
# PASS pattern hit count == 4
# PASS no computed pair/sub/literal hit
# PASS ioctl 0x8201 site count == 4
# PASS libipc_core ipcMsgSend 0x8201 site, no target constant nearby
# CHECK: PASS
```

Deterministic: two runs, identical stdout
(`12bbd6807c37085af2c1d2b4ab92c6a0823add47a6c2b840b95810d211b26725`).
Script SHA-256:
`ff5a2a7d7f2d85ae33d49cb1f2a4337676af7bf90abb932a41a40774f5a82a78`.

---

## 11. Handoff

* **Report:** `research/disassembly/T-394-h2-computed-constant-scan.md`.
* **Script:** `scripts/disassembly/t394_h2_computed_constant_scan.py`.
* **Commit:** recorded by the lead after commit/push.
* **Headline:** **H2-negative for the searched classes** — no `.text`
  `movw`/`movt`, `mov`/`movt`, `0x1B`+`sub #6`, or `0x1B` literal+`sub #6`
  construction; the only real `0x8201` site is `libipc_core.so`'s `ipcMsgSend`
  wrapper with no message-id constant within ±512 B. The strongest hit is that
  `libipc_core.so` `0x1080` site, classified as the ioctl wrapper, not a
  producer of `0xF0000015`.
* **Single biggest blind spot:** the **caller-supplied message-id constants of
  `ipcMsgSend`** and the other computed forms (`add`/`orr`, table-indexed,
  runtime-assembled). The scan's negative closes the three approved classes,
  not the computed half "fully".
* **What the lead should record:** H2-negative (scoped) for T-394; the SNAP2
  hunt proceeds under the T-390 decision rule; T-379's L2 site remains the only
  candidate; no build/flash authorization is implied.

---

## Appendix A — the 46 exact-immediate sites (all non-code except the `Image` data area)

The scan records every `movw #0x0015`, `movw #0x001B` and `movt #0xF000`
site. All are data/relocation/symbol/DWARF/raw-firmware/`Image` data; **none is
in `.text`**. `libc.so.0` and `libuClibc-0.9.33.2.so` share the same spans
(duplicate file content), so their two `movt` rows are the same underlying
bytes.

| Kind | Imm | Rd | File | File offset | Section |
|---|---:|---:|---|---:|---|
| `MOVW` | 0x0015 | r0 | `usr/lib/libssl.so.1.0.0` | `0x3FFCC` (262,092) | `.data` |
| `MOVW` | 0x001B | r0 | `usr/lib/libssl.so.1.0.0` | `0x400EC` (262,380) | `.data` |
| `MOVW` | 0x0015 | r12 | `usr/lib/libssl.so.1.0.0` | `0x40E6C` (265,836) | `.data` |
| `MOVW` | 0x001B | r12 | `usr/lib/libssl.so.1.0.0` | `0x40F8C` (266,124) | `.data` |
| `MOVT` | 0xF000 | r5 | `usr/lib/libcrypto.so.1.0.0` | `0x104A58` (1,067,608) | `.rodata` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0x1A4D4` (107,732) | `uipc.o/:.symtab` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0x76364` (484,196) | `sbc_synthesis.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0x846FC` (542,460) | `sbc_encoder.o/:.rel.debug_info` |
| `MOVW` | 0x0015 | r0 | `usr/lib/libbsa.a` | `0x9112C` (594,220) | `bsa_mgt_int.o/:.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xA1D50` (662,864) | `bsa_mgt_int.o/:.symtab` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xA38B0` (669,872) | `bsa_mgt_int.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xA77A0` (685,984) | `bsa_mgt_int.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xABD4C` (703,820) | `bsa_dm_api.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xAE444` (713,796) | `bsa_cl_dm_int.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xBB134` (766,260) | `bsa_sec_api.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xBBB3C` (768,828) | `bsa_sec_api.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xD08FC` (854,268) | `bsa_cl_tm_int.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xDC10C` (901,388) | `bsa_ftc_api.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0xE8030` (950,320) | `bsa_hh_api.o/:.rel.debug_info` |
| `MOVW` | 0x001B | r0 | `usr/lib/libbsa.a` | `0xF1B54` (990,036) | `bsa_mce_api.o/:.debug_info` |
| `MOVW` | 0x001B | r0 | `usr/lib/libbsa.a` | `0xF2E0C` (994,828) | `bsa_mce_api.o/:.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0x1000E0` (1,048,800) | `bsa_pbs_api.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0x12E450` (1,238,096) | `bsa_cl_av_int.o/:.rel.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libbsa.a` | `0x13D938` (1,300,792) | `bsa_avk_api.o/:.rel.debug_info` |
| `MOVW` | 0x0015 | r0 | `usr/lib/libbsa.a` | `0x184CB8` (1,592,504) | `bsa_mesh_api.o/:.debug_info` |
| `MOVW` | 0x0015 | r0 | `usr/lib/libbsa.a` | `0x18EFB4` (1,634,228) | `bsa_cce_api.o/:.debug_info` |
| `MOVT` | 0xF000 | r0 | `usr/lib/libabbthost.a` | `0xFD68` (64,872) | `/24:?` |
| `MOVW` | 0x0015 | r0 | `usr/lib/libabbsa.a` | `0x100D0` (65,744) | `app_disc.o/:.debug_loc` |
| `MOVW` | 0x001B | r0 | `usr/lib/libabbsa.a` | `0x63B9C` (408,476) | `/0:.debug_info` |
| `MOVW` | 0x001B | r0 | `usr/lib/libabbsa.a` | `0x63C00` (408,576) | `/0:.debug_info` |
| `MOVW` | 0x001B | r0 | `usr/lib/libabbsa.a` | `0x66F48` (421,704) | `/0:.debug_info` |
| `MOVW` | 0x001B | r0 | `usr/lib/libabbsa.a` | `0x93D64` (605,540) | `/51:.debug_info` |
| `MOVW` | 0x0015 | r0 | `usr/lib/libabbsa.a` | `0x95324` (611,108) | `/51:.debug_info` |
| `MOVW` | 0x0015 | r0 | `usr/bin/wpa_supplicant` | `0x1A529C` (1,725,084) | `.data` |
| `MOVW` | 0x0015 | r0 | `usr/bin/wpa_supplicant` | `0x1A5314` (1,725,204) | `.data` |
| `MOVT` | 0xF000 | r0 | `sbin/upgraded` | `0x2ACB8` (175,288) | `.rodata` |
| `MOVW` | 0x0015 | r12 | `lib/modules/3.18.11/modules.alias.bin` | `0x368` (872) | `raw` |
| `MOVT` | 0xF000 | r0 | `lib/libuClibc-0.9.33.2.so` | `0x61CF4` (400,628) | `.rodata` |
| `MOVT` | 0xF000 | r5 | `lib/libuClibc-0.9.33.2.so` | `0x7A04C` (499,788) | `.rodata` |
| `MOVT` | 0xF000 | r0 | `lib/libc.so.0` | `0x61CF4` (400,628) | `.rodata` |
| `MOVT` | 0xF000 | r5 | `lib/libc.so.0` | `0x7A04C` (499,788) | `.rodata` |
| `MOVW` | 0x0015 | r13 | `lib/firmware/fw_bcm43456c5_ag_mfg.bin` | `0x1793C` (96,572) | `raw` |
| `MOVW` | 0x001B | r14 | `lib/firmware/fw_bcm43456c5_ag_mfg.bin` | `0x1C060` (114,784) | `raw` |
| `MOVW` | 0x0015 | r13 | `lib/firmware/fw_bcm43456c5_ag.bin` | `0x7A184` (500,100) | `raw` |
| `MOVW` | 0x0015 | r13 | `lib/firmware/bcmfw.bin` | `0x79520` (496,928) | `raw` |
| `MOVW` | 0x0015 | r0 | `zImage/decompressed Image` | `0x3263D0` (3,302,352) | `Image` (data-like) |
