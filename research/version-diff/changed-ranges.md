# Aligned changed ranges — 1.01 → 1.20 → 1.30 → 2.00

**Task:** T-004 · **Owner:** firmware-diff · **Date:** 2026-11-11
**Tool:** `scripts/version-diff/fpdiff.py` 1.0.0 (CPython 3.14.6, stdlib only).
**Inputs:** the four images in `research/version-diff/version-manifest.md`
(SHA-256 re-verified there; no mismatch).
**Definition of done for this file:** every changed range is tied to a validated
structure or explicitly labelled unaligned bulk; no range is claimed to
implement a feature.

All ranges are `[start, end)` absolute file offsets, hexadecimal, end-exclusive.
All sizes are bytes. `A → B` means "A is the earlier file".

---

## 1. Method and why it is deterministic

Four files, four lengths, and — after `0x82A3D20` — four different internal
layouts. A single comparison cannot be both meaningful and assumption-free, so
three independent measures are reported and kept separate:

| Measure | Command | Alignment assumption | What it answers |
|---|---|---|---|
| **M1 same-offset bytes** | `diff` | none (byte *i* vs byte *i*) | mechanical identity at a common offset grid |
| **M2 block identity** | `mapblocks` | none; hash of every 4096-B block, looked up in the other file | *content* preserved / moved / new, independent of offset |
| **M3 string anchors** | `anchors` | none; exact 64-byte printable keys | distinct strings preserved, independent of offset and of block alignment |

Details:

* **M1** uses a 4096-B grid (divides every validated structure boundary:
  `0x200`, `0xA2C00`, `0xA3D20`, `0x7800000`, `0xA00000`), reports exact
  differing-byte counts (not just block counts), and coalesces differing cells
  into maximal runs. A **constant-fill** cell (all `0xFF`, or the 2.00 `0x00`
  run) is counted separately: two erase-filled cells are trivially equal and
  must never be read as "unchanged content".
* **M2** reports four disjoint classes over unique non-fill blocks:
  identical-at-same-offset, identical-at-a-constant-delta (= moved),
  present in A only, present in B only. Duplicate blocks are counted per file
  (967 / 967 / 967 / 972) and excluded from the unique analysis.
  **Limitation:** a block can only match if the shift is a multiple of 4096 B.
  For pairs whose tail shifts are not (`+0x1674B8`, `-0x17C80`) the moved
  content is undercounted; M3 corrects for exactly those cases.
* **M3** keys each maximal printable run ≥ 64 B by the SHA-256 of its first
  64 bytes and drops keys that occur twice in one file (874–945 dropped per
  file). It measures *distinct strings*, not bytes — which is why it can report
  ~99 % string retention where M2 reports 0 % block retention for the same
  payload (strings identical, neighbouring bytes different).
* **Structure-aligned metadata** (`regiondiff`) compares HDR3 / DRAMPAR3V /
  trailer / header at *relative* offsets, because absolute offsets after
  `0x82A3D20` move by up to 2.1 MB between versions. This is the only correct
  alignment for those structures.
* **Suffix alignment, stated explicitly:** `common_suffix_eof` right-aligns the
  two **end-of-file** positions; `common_suffix_content` right-aligns the two
  **header-field-0x10 content ends** (trailer excluded). The latter is used for
  interpretation because 1.01 has no trailer, so the EOF-anchored number compares
  1.01 payload against 1.20 trailer and returns 0 (a real result, not a bug).

### Cross-version summary (all M1/M2/M3 headline numbers)

| | 1.01 → 1.20 | 1.20 → 1.30 | 1.30 → 2.00 | 1.01 → 2.00 |
|---|---|---|---|---|
| size A / B | 162,254,474 / 163,727,242 | 163,727,242 / 163,630,698 | 163,630,698 / 165,795,434 | 162,254,474 / 165,795,434 |
| size delta | **+1,472,768** (`+0x167900`) | **−96,544** (`−0x17920`) | **+2,164,736** (`+0x210800`) | **+3,540,960** (`+0x3607E0`) |
| `common_prefix` | 17 (`0x11`) | 16 (`0x10`) | 17 (`0x11`) | 16 (`0x10`) |
| `common_suffix_eof` | 0 | 941 (`0x3AD`) | 941 (`0x3AD`) | 0 |
| `common_suffix_content` | 4,214 (`0x1076`) | 1,874 (`0x752`) | 6,234 (`0x185A`) | 1,874 (`0x752`) |
| differing bytes at same offset | 26,157,348 (**16.12 %**) | 32,373,553 (**19.78 %**) | 125,203,389 (**76.52 %**) | 125,573,679 (**77.39 %**) |
| identical **non-fill** bytes at same offset | 97,414,502 (**60.04 %**) | 90,727,225 (**55.45 %**) | 11,401,901 (**6.97 %**) | 11,359,323 (**7.00 %**) |
| 1 MiB cells identical (non-fill) | 124/154 (98) | 115/156 (88) | 18/156 (**1**) | 16/154 (**0**) |
| M2: A's unique non-fill blocks found in B | 22,803/28,900 (**78.9 %**) | 22,114/28,838 (**76.7 %**) | 20,337/28,828 (**70.5 %**) | 19,846/28,900 (**68.7 %**) |
| … of which **moved**, not in place | 2.5 % | 7.7 % | **99.2 %** | 99.2 % |
| M2 bytes: in place / moved / A-only / B-only | 91.1 / 2.29 / 24.97 / 24.72 MB | 83.6 / 6.96 / 27.54 / 27.50 MB | 0.70 / **82.6** / 34.78 / 47.53 MB | 0.68 / 80.6 / 37.09 / 49.54 MB |
| M3: shared distinct strings | 17,505/17,519 (**99.9 %**) | 17,514/17,528 (**99.9 %**) | 17,369/17,546 (**99.0 %**) | 17,342/17,519 (**99.0 %**) |

**The 1 MiB numbers reproduce T-001 §7.3 exactly** (124/154, 115/156, 18/156)
and also 1.01 vs 2.00 (16/154). They are **superseded in interpretation**: 98 of
the 124 "identical MiB" in 1.01→1.20, 88 of 115 in 1.20→1.30, and 1 of 18 in
1.30→2.00 are constant-fill regions; for 1.01→2.00 **all 16** are fill. The
coarse window count therefore overstates real content retention, which is why
M2/M3 are the primary instruments here.

**Reading of the table.** 1.01→1.20 and 1.20→1.30 are *in-place* changes: about
60 % / 55 % of all bytes are identical at the same offset, and 98 % / 96 % of
volume A's content blocks are found in the next version, mostly unmoved. 2.00
is different in kind: only 7 % of bytes are identical at the same offset, but
**70.5 % of 1.30's content blocks exist somewhere in 2.00, 99.2 % of them at a
different offset**. That is the signature of re-layout, not regeneration — see
§5 (H7).

---

## 2. 1.01 → 1.20

### 2.1 Structural / metadata changes (exact)

| Structure | Change | Bytes changed |
|---|---|---|
| header `[0,0x200)` | slots `0x10`, `0x1C`, `0x24`, `0x28`, `0x1FC` only | 11 of 512, in 5 runs: `[0x11,0x13)`, `[0x1E,0x1F)`, `[0x25,0x27)`, `[0x29,0x2B)`, `[0x1FC,0x200)` |
| `loader` `[0x200,0xA2C00)` | **none** | 0 of 666,112 (SHA-256 equal) |
| `HDR1` `[0xA2C00,0xA3C00)` | **none** | 0 of 4,096 |
| `HDR2` `[0xA3C00,0xA3D20)` | **none** | 0 of 288 |
| `firstburn` `[0x82A3D20,0x82A3D4C)` | digits only | 14 of 44 |
| HDR3 (2,160 B, relative) | **none** — count stays 19 | 0 of 2,160 |
| DRAMPAR3V (1,786 B, relative) | **none** | 0 of 1,786 |
| trailer | **absent → present**, `0x500` at `0x9C2428A` | +1,280 appended |
| content length `0x10` | `0x9ABCE8A` → `0x9C2428A` | +`0x167400` (1,471,488) |
| file size | → `0x9C2478A` | +`0x167900` = `0x167400` payload + `0x500` trailer |

The +`0x167900` file growth is **fully accounted for** by the payload growth
`0x167400` plus the new `0x500` trailer; the 2,160-byte HDR3 does not change
size. No other structural difference exists outside the payload.

### 2.2 Fixed-offset structures (M1, same-offset grid)

| Region | Extent | 4 KiB cells | % cells differing at same offset |
|---|---|---|---|
| header | `[0x0,0x200)` | 1 | 100 % (11 bytes; see 2.1) |
| loader | `[0x200,0xA2C00)` | 163 | **0.0 %** |
| HDR1 | `[0xA2C00,0xA3C00)` | 1 | **0.0 %** |
| HDR2 | `[0xA3C00,0xA3D20)` | 1 | **0.0 %** |
| volume A | `[0xA3D20,0x78A3D20)` | 30,720 | **2.3 %** (693 cells ≈ 2.84 MB) |
| volume B | `[0x78A3D20,0x82A3D20)` | 2,560 | **0.0 %** (volume B images byte-identical) |

M2 detail: 98.3 % of volume A's unique non-fill blocks are found in 1.20
(22,079 in place, 294 moved; 391 blocks = 1.6 MB of content not found at all),
i.e. volume A is essentially the *same content*, with one ~1.14 MB region
shifted backwards by 36 KiB (the `-0x9000` segment in 2.3).

### 2.3 Aligned segments (M2, constant-delta runs ≥ 3 blocks)

| Delta (B − A) | A start | A end | B start | Blocks | Bytes |
|---|---|---|---|---|---|
| `+0x0` | `0x2B6000` | `0x22A8000` | `0x2B6000` | 8,178 | 33,497,088 |
| `+0x0` | `0x3B9E000` | `0x42BF000` | `0x3B9E000` | 1,825 | 7,475,200 |
| `+0x0` | `0x483B000` | `0x4DB6000` | `0x483B000` | 1,403 | 5,746,688 |
| `-0x9000` | `0x6526000` | `0x665C000` | `0x651D000` | 276 | 1,130,496 |
| `+0x166000` | `0x96B7000` | `0x9807000` | `0x981D000` | 263 | 1,077,248 |

(The `+0x0` rows are the largest contiguous unchanged runs; the full list of 11
delta groups is in `evidence-log.txt` §5.)

**Payload tail.** The post-`firstburn` payload is *not* one shift: M3 shows
2,950 shared payload strings spread over `+0x165FFC … +0x1674B9` (a ~5.3 KB
spread of deltas) and M2 finds only 4.5 % of payload blocks in 1.20 (266 moved,
5,704 A-only). The payload's string table survived; its 4 KiB windows did not.

### 2.4 Changed runs at 4 KiB granularity (M1, complete: 11 runs)

Runs at offsets ≥ `0x82A3D20` are in the region whose absolute offset is
version-dependent; there they mix real change with displacement (1.01→1.20 adds
1.47 MB, so everything after an insertion point differs at the same offset).
The structure-aligned truth for those structures is in 2.1.

| # | start | end | len | region in A | region in B |
|---|---|---|---|---|---|
| 1 | `0x8523000` | `0x9ABCE8A` | `0x1599E8A` | payload(post-firstburn) | payload(post-firstburn) |
| 2 | `0x63B7000` | `0x6644000` | `0x28D000` | volumeA | volumeA |
| 3 | `0x82C3000` | `0x84D6000` | `0x213000` | payload(post-firstburn) | payload(post-firstburn) |
| 4 | `0x6652000` | `0x665C000` | `0xA000` | volumeA | volumeA |
| 5 | `0x63A3000` | `0x63AC000` | `0x9000` | volumeA | volumeA |
| 6 | `0x63AD000` | `0x63B6000` | `0x9000` | volumeA | volumeA |
| 7 | `0x6399000` | `0x63A1000` | `0x8000` | volumeA | volumeA |
| 8 | `0x140000` | `0x143000` | `0x3000` | volumeA | volumeA |
| 9 | `0xBC000` | `0xBE000` | `0x2000` | volumeA | volumeA |
| 10 | `0x0` | `0x1000` | `0x1000` | header | header |
| 11 | `0x82A3000` | `0x82A4000` | `0x1000` | volumeB | volumeB |

### 2.5 Reading (1.01 → 1.20)

**In-place update with a payload-tail re-layout.** Volume A (the 120 MiB FAT
resource volume) keeps 98.3 % of its content blocks; only 693 cells
(≈2.84 MB, 2.3 %) differ at the same offset, concentrated in
`[0x6399000,0x6644000)` — the end of the volume's used area (the 0xFF erase fill
in 1.01 begins at `0x665B720`, measured; 2.00's begins at `0x7095F20`). The structural
scaffolding (loader, HDR1, HDR2, HDR3, DRAMPAR3V) is unchanged except the
header offsets and the `firstburn` digits. The `+1.47 MB` growth is a payload
change, and it is *not* a uniform shift of the payload.

---

## 3. 1.20 → 1.30

### 3.1 Structural / metadata changes (exact)

| Structure | Change | Bytes changed |
|---|---|---|
| header | slots `0x10`, `0x1C`, `0x24`, `0x28`, `0x1FC` only | 13 of 512, in 5 runs (`0x10`–`0x12`, `0x1E`, `0x25`–`0x26`, `0x28`–`0x2A`, `0x1FC`–`0x1FF`) |
| loader / HDR1 / HDR2 | **none** | 0 / 0 / 0 |
| `firstburn` | digits only | 6 of 44 |
| **HDR3** | count 19 → 21; the two new `0x70`-byte records appended | **1 byte changed** (count at `HDR3+0x10`) + **224 bytes appended**; lengths `0x870` → `0x950` |
| DRAMPAR3V | **none** | 0 of 1,786 |
| trailer | 256-byte blob + two self-referential `T` fields | 262 of 1,280 (blob `[0,0x100)` = 256 B, plus 3 B at `+0x134` and 3 B at `+0x150`) |
| content length | `0x9C2428A` → `0x9C0C96A` | −`0x17920` (96,544) |
| file size | → `0x9C0CE6A` | −`0x17920` |

Size arithmetic closes exactly: payload **−96,768** (`0x17A00`) + HDR3 **+224**
(`0xE0`) = content **−96,544**, trailer unchanged at `0x500`.

The two appended HDR3 records are the only *structural* growth: records 19 and
20, `B:\USER_RES\LOG_DSC0.BIN` and `B:\USER_RES\LOG_FMT0.BIN`. The first 2,160
bytes (count field included, modulo the count byte) are identical, so the list
was not rewritten, only extended. **This is a name-list change only** — the
contents of those files were not read (no extraction).

### 3.2 Fixed-offset structures (M1)

| Region | 4 KiB cells | % differing |
|---|---|---|
| header | 1 | 100 % |
| loader | 163 | **0.0 %** |
| HDR1 | 1 | **0.0 %** |
| HDR2 | 1 | **0.0 %** |
| volume A | 30,720 | **9.6 %** (2,948 cells ≈ 12.1 MB) |
| volume B | 2,560 | **0.1 %** — exactly 3 cells, `[0x78B1000,0x78B4000)` |

Volume B is byte-identical between 1.01 and 1.20 (`sha256 2f6aa6d9…`) and
differs from 1.30's (`b8827f21…`) in exactly those 3 cells; 1.30 and 2.00 share
that new volume-B image.

### 3.3 Aligned segments (M2, constant-delta runs ≥ 10 blocks)

| Delta | A start | A end | B start | Blocks | Bytes |
|---|---|---|---|---|---|
| `+0x0` | `0x2B6000` | `0x22A8000` | `0x2B6000` | 8,178 | 33,497,088 |
| `+0x0` | `0x3B9E000` | `0x42BF000` | `0x3B9E000` | 1,825 | 7,475,200 |
| `+0x0` | `0x483B000` | `0x4DB6000` | `0x483B000` | 1,403 | 5,746,688 |
| `+0x2000` | `0x5B2F000` | `0x5CF3000` | `0x5B31000` | 452 | 1,851,392 |
| `+0x0` | `0x55A7000` | `0x5AA0000` | `0x55A7000` | 1,273 | 5,214,208 |
| `+0x3000` | `0x6184000` | `0x62AB000` | `0x6187000` | 295 | 1,208,320 |
| `-0x1A000` | `0x981D000` | `0x98C5000` | `0x9803000` | 168 | 688,128 |

M2 detail: volume A keeps **95.7 %** of its content blocks (20,252 in place,
1,516 moved, 987 A-only). The payload keeps **3.1 %** (1 in place, 184 moved,
5,732 A-only) while M3 finds 2,959 shared payload strings at deltas
`−0x17AB4 … −0x19F50`. So the payload's layout changed at several points
(~10 KB spread of deltas), not at one.

### 3.4 Changed runs at 4 KiB granularity (M1, complete: 16 runs)

Run 15 (`[0x78A3000,0x78A4000)`) straddles the volume A/B boundary at
`0x78A3D20` (3,328 B in A, 736 B in B); the label shows the dominant side.

| # | start | end | len | region in A | region in B |
|---|---|---|---|---|---|
| 1 | `0x86C3000` | `0x9B5A000` | `0x1497000` | payload(post-firstburn) | payload(post-firstburn) |
| 2 | `0x60F3000` | `0x6656000` | `0x563000` | volumeA | volumeA |
| 3 | `0x5AC6000` | `0x5EF4000` | `0x42E000` | volumeA | volumeA |
| 4 | `0x82C6000` | `0x84D6000` | `0x210000` | payload(post-firstburn) | payload(post-firstburn) |
| 5 | `0x5F18000` | `0x60A5000` | `0x18D000` | volumeA | volumeA |
| 6 | `0x9B87000` | `0x9C0CE6A` | `0x85E6A` | payload(post-firstburn) | payload(post-firstburn) |
| 7 | `0xFC000` | `0x143000` | `0x47000` | volumeA | volumeA |
| 8 | `0x5AA0000` | `0x5AB4000` | `0x14000` | volumeA | volumeA |
| 9 | `0x9B5B000` | `0x9B67000` | `0xC000` | payload(post-firstburn) | payload(post-firstburn) |
| 10 | `0x5AB9000` | `0x5AC1000` | `0x8000` | volumeA | volumeA |
| 11 | `0xBA000` | `0xBE000` | `0x4000` | volumeA | volumeA |
| 12 | `0x78B1000` | `0x78B4000` | `0x3000` | volumeB | volumeB |
| 13 | `0x82C3000` | `0x82C5000` | `0x2000` | payload(post-firstburn) | payload(post-firstburn) |
| 14 | `0x0` | `0x1000` | `0x1000` | header | header |
| 15 | `0x78A3000` | `0x78A4000` | `0x1000` | volumeA | volumeA |
| 16 | `0x82A3000` | `0x82A4000` | `0x1000` | volumeB | volumeB |

### 3.5 Reading (1.20 → 1.30)

**In-place update with small local insertions.** 55.45 % of all bytes are
identical at the same offset; volume A is 95.7 % the same content, with
~12.1 MB changed and two small forward shifts (`+0x2000`, `+0x3000`, i.e. 8 KiB
and 12 KiB) in the `0x5AA0000 … 0x62AB000` area — consistent with file-level
growth inside the volume, but that attribution is **UNPROVEN** (no FAT parse
here). The only structural change is HDR3's count + two appended name records.
The 96,544-byte shrink is a payload shrink of 96,768 plus HDR3 growth of 224.

---

## 4. 1.30 → 2.00 (the H7 pair)

### 4.1 Structural / metadata changes (exact)

| Structure | Change | Bytes changed |
|---|---|---|
| header | slots `0x10`, `0x1C`, `0x24`, `0x28`, `0x1FC` only | 11 of 512, in 5 runs (`0x11`–`0x13`, `0x1E`, `0x25`–`0x27`, `0x29`–`0x2B`, `0x1FC`–`0x200`) |
| loader / HDR1 / HDR2 | **none** | 0 / 0 / 0 |
| `firstburn` | digits only | 13 of 44 |
| HDR3 | **none** — count 21, all 2,384 bytes identical | 0 of 2,384 |
| DRAMPAR3V | **none** | 0 of 1,786 |
| trailer | 255 of the 256-byte blob + two `T` fields | 259 of 1,280 |
| content length | `0x9C0C96A` → `0x9E1D16A` | +`0x210800` (2,164,736) |
| file size | → `0x9E1D66A` | +`0x210800` |

Size arithmetic closes exactly: HDR3 size unchanged, trailer unchanged, so the
entire +2,164,736 growth is payload. **No structural change at all** beyond the
header offsets, the `firstburn` digits and the trailer's opaque 256-byte blob.
Notably the component *list* (HDR3) is identical between 1.30 and 2.00 — the
name-list change happened at 1.30, not at 2.00.

### 4.2 Fixed-offset structures (M1)

| Region | 4 KiB cells | % differing |
|---|---|---|
| header | 1 | 100 % (11 bytes) |
| loader | 163 | **0.0 %** |
| HDR1 | 1 | **0.0 %** |
| HDR2 | 1 | **0.0 %** |
| volume A | 30,720 | **88.1 %** (27,057 cells ≈ 110.8 MB) |
| volume B | 2,560 | **0.0 %** (byte-identical: `b8827f21…`) |

The 88.1 % same-offset delta in volume A is *not* 110.8 MB of new data. The
movement-invariant accounting (4.3) shows 88.6 % of 1.30's volume-A content
blocks are present in 2.00 at a different offset.

### 4.3 Movement-invariant content accounting (M2)

| Class | Blocks | Bytes |
|---|---|---|
| identical at same offset | 170 | 696,320 |
| identical, moved by a constant delta | **20,167** | **82,604,032** |
| present in A only (changed or removed) | 8,491 | 34,779,136 |
| present in B only (new or changed) | 11,604 | 47,529,984 |

Per structure of 1.30 (unique non-fill blocks, movement-invariant):

| Region | Blocks | in place | moved | A only | content found in 2.00 |
|---|---|---|---|---|---|
| loader | 159 | 159 | 0 | 0 | **100 %** |
| volume A | 22,757 | 6 | **20,166** | 2,585 | **88.6 %** |
| volume B | 5 | 4 | 0 | 1 | 80 % (5 unique blocks only) |
| **payload(post-firstburn)** | **5,905** | **1** | **1** | **5,903** | **0.0 %** |

### 4.4 Aligned segments (M2, contiguous constant-delta runs; the 8 longest shown)

| Delta | A start | A end | B start | B end | Blocks | Bytes |
|---|---|---|---|---|---|---|
| `+0x7000` | `0x2B6000` | `0x22A8000` | `0x2BD000` | `0x22AF000` | 8,178 | 33,497,088 |
| `+0x7000` | `0x3B9E000` | `0x42BB000` | `0x3BA5000` | `0x42C2000` | 1,821 | 7,458,816 |
| `+0x6000` | `0x483B000` | `0x4D44000` | `0x4841000` | `0x4D4A000` | 1,289 | 5,279,744 |
| `+0x969000` | `0x55A7000` | `0x5A5B000` | `0x5F10000` | `0x63C4000` | 1,204 | 4,931,584 |
| `+0x969000` | `0x5419000` | `0x55A6000` | `0x5D82000` | `0x5D8F000` | 397 | 1,626,112 |
| `+0xA40000` | `0x652A000` | `0x663F000` | `0x6F6A000` | `0x6F7F000` | 277 | 1,134,592 |
| `+0x6000` | `0x4574000` | `0x466F000` | `0x457A000` | `0x4675000` | 251 | 1,028,096 |
| `+0xA32000` | `0x5CF3000` | `0x5DAF000` | `0x6725000` | `0x67E1000` | 188 | 770,048 |

Delta-group extents (span of all blocks in each group, not necessarily
contiguous) make the piecewise structure explicit:

| Delta | Blocks | A span | B span |
|---|---|---|---|
| `+0x7000` | 14,653 | `[0x143000,0x42BB000)` | `[0x14A000,0x42C2000)` |
| `+0x6000` | 2,405 | `[0x42BD000,0x4D44000)` | `[0x42C3000,0x4D4A000)` |
| `+0x969000` | 2,098 | `[0x51D6000,0x5A5B000)` | `[0x5B3F000,0x63C4000)` |
| `+0xA0xxxx … +0xA4xxxx` (family of ≥9 deltas) | ≈875 | `[0x5BA5000,0x6656000)` | `[0x65AE000,0x7096000)` |
| `-0x5A000` | 104 | `[0x4DA5000,0x4E82000)` | `[0x4D4B000,0x4E28000)` |
| `+0x0` | 170 | `[0x1000,0x82C6000)` | `[0x1000,0x82C6000)` |

Every non-zero-delta group's A span lies inside volume A
(`[0xA3D20,0x78A3D20)`); the `+0x0` group is the loader plus unchanged
volume-A/volume-B blocks. The post-`firstburn` payload contributes essentially
no moved blocks (1 in place, 1 moved). **The piecewise re-layout is therefore
confined to volume A**; the fixed structures before it and volume B are
untouched at block level.

### 4.5 Changed runs at 4 KiB granularity (M1, complete: 107 runs)

Everything at offsets ≥ `0x82A3D20` is displacement-dominated for this pair:
2.00's payload is 2,164,736 B longer and its shared strings appear ≈2.15–2.16 MB
later relative to the payload start, so the same-offset comparison reports
change even where content is preserved. Use 4.3/4.4 for those.

| # | start | end | len | region in A | region in B |
|---|---|---|---|---|---|
| 1 | `0x4DDF000` | `0x7096000` | `0x22B7000` | volumeA | volumeA |
| 2 | `0x2B6000` | `0x2463000` | `0x21AD000` | volumeA | volumeA |
| 3 | `0x86C3000` | `0x9C0CE6A` | `0x1549E6A` | payload(post-firstburn) | payload(post-firstburn) |
| 4 | `0x3B8C000` | `0x42F5000` | `0x769000` | volumeA | volumeA |
| 5 | `0x483B000` | `0x4DC0000` | `0x585000` | volumeA | volumeA |
| 6 | `0x36CE000` | `0x3A2F000` | `0x361000` | volumeA | volumeA |
| 7 | `0x3242000` | `0x34CE000` | `0x28C000` | volumeA | volumeA |
| 8 | `0x82C6000` | `0x84D6000` | `0x210000` | payload(post-firstburn) | payload(post-firstburn) |
| 9 | `0x4574000` | `0x469C000` | `0x128000` | volumeA | volumeA |
| 10 | `0x2AFE000` | `0x2C23000` | `0x125000` | volumeA | volumeA |
| 11 | `0x444A000` | `0x4564000` | `0x11A000` | volumeA | volumeA |
| 12 | `0x2D8D000` | `0x2E7B000` | `0xEE000` | volumeA | volumeA |
| 13 | `0x3A76000` | `0x3B62000` | `0xEC000` | volumeA | volumeA |
| 14 | `0x27B6000` | `0x289F000` | `0xE9000` | volumeA | volumeA |
| 15 | `0x4772000` | `0x483A000` | `0xC8000` | volumeA | volumeA |
| 16 | `0x46AC000` | `0x4762000` | `0xB6000` | volumeA | volumeA |
| 17 | `0x2C66000` | `0x2CF4000` | `0x8E000` | volumeA | volumeA |
| 18 | `0xE3000` | `0x15D000` | `0x7A000` | volumeA | volumeA |
| 19 | `0x4326000` | `0x43A0000` | `0x7A000` | volumeA | volumeA |
| 20 | `0x3188000` | `0x31FF000` | `0x77000` | volumeA | volumeA |
| 21 | `0x3116000` | `0x3186000` | `0x70000` | volumeA | volumeA |
| 22 | `0x28E2000` | `0x294A000` | `0x68000` | volumeA | volumeA |
| 23 | `0x296A000` | `0x29CB000` | `0x61000` | volumeA | volumeA |
| 24 | `0x2CF7000` | `0x2D41000` | `0x4A000` | volumeA | volumeA |
| 25 | `0x2D43000` | `0x2D8A000` | `0x47000` | volumeA | volumeA |
| 26 | `0x2FE3000` | `0x3029000` | `0x46000` | volumeA | volumeA |
| 27 | `0x256C000` | `0x25B1000` | `0x45000` | volumeA | volumeA |
| 28 | `0x25B7000` | `0x25FC000` | `0x45000` | volumeA | volumeA |
| 29 | `0x2602000` | `0x2647000` | `0x45000` | volumeA | volumeA |
| 30 | `0x2A1D000` | `0x2A61000` | `0x44000` | volumeA | volumeA |
| 31 | `0x2A68000` | `0x2AAC000` | `0x44000` | volumeA | volumeA |
| 32 | `0x2AB3000` | `0x2AF7000` | `0x44000` | volumeA | volumeA |
| 33 | `0x35DC000` | `0x3619000` | `0x3D000` | volumeA | volumeA |
| 34 | `0x3627000` | `0x3664000` | `0x3D000` | volumeA | volumeA |
| 35 | `0x3672000` | `0x36AF000` | `0x3D000` | volumeA | volumeA |
| 36 | `0x268A000` | `0x26C4000` | `0x3A000` | volumeA | volumeA |
| 37 | `0x2720000` | `0x275A000` | `0x3A000` | volumeA | volumeA |
| 38 | `0x3085000` | `0x30BF000` | `0x3A000` | volumeA | volumeA |
| 39 | `0x2E91000` | `0x2EC6000` | `0x35000` | volumeA | volumeA |
| 40 | `0x34E5000` | `0x351A000` | `0x35000` | volumeA | volumeA |
| 41 | `0x3530000` | `0x3565000` | `0x35000` | volumeA | volumeA |
| 42 | `0x43CF000` | `0x4401000` | `0x32000` | volumeA | volumeA |
| 43 | `0x24C9000` | `0x24F9000` | `0x30000` | volumeA | volumeA |
| 44 | `0x3A30000` | `0x3A60000` | `0x30000` | volumeA | volumeA |
| 45 | `0x2ED1000` | `0x2EFD000` | `0x2C000` | volumeA | volumeA |
| 46 | `0x276B000` | `0x2794000` | `0x29000` | volumeA | volumeA |
| 47 | `0x2FB2000` | `0x2FDA000` | `0x28000` | volumeA | volumeA |
| 48 | `0x357B000` | `0x35A2000` | `0x27000` | volumeA | volumeA |
| 49 | `0x3B64000` | `0x3B8B000` | `0x27000` | volumeA | volumeA |
| 50 | `0x17B000` | `0x1A1000` | `0x26000` | volumeA | volumeA |
| 51 | `0x2F37000` | `0x2F5C000` | `0x25000` | volumeA | volumeA |
| 52 | `0x2F82000` | `0x2FA7000` | `0x25000` | volumeA | volumeA |
| 53 | `0x3035000` | `0x3058000` | `0x23000` | volumeA | volumeA |
| 54 | `0x441C000` | `0x443F000` | `0x23000` | volumeA | volumeA |
| 55 | `0x26F0000` | `0x270F000` | `0x1F000` | volumeA | volumeA |
| 56 | `0x247D000` | `0x2499000` | `0x1C000` | volumeA | volumeA |
| 57 | `0x2653000` | `0x2669000` | `0x16000` | volumeA | volumeA |
| 58 | `0x4402000` | `0x4417000` | `0x15000` | volumeA | volumeA |
| 59 | `0xAC000` | `0xC0000` | `0x14000` | volumeA | volumeA |
| 60 | `0x2EFE000` | `0x2F11000` | `0x13000` | volumeA | volumeA |
| 61 | `0x298000` | `0x2A8000` | `0x10000` | volumeA | volumeA |
| 62 | `0x249F000` | `0x24AE000` | `0xF000` | volumeA | volumeA |
| 63 | `0x2F1C000` | `0x2F25000` | `0x9000` | volumeA | volumeA |
| 64 | `0x2F67000` | `0x2F70000` | `0x9000` | volumeA | volumeA |
| 65 | `0x306B000` | `0x3074000` | `0x9000` | volumeA | volumeA |
| 66 | `0x255E000` | `0x2566000` | `0x8000` | volumeA | volumeA |
| 67 | `0x2A0E000` | `0x2A16000` | `0x8000` | volumeA | volumeA |
| 68 | `0x35C6000` | `0x35CE000` | `0x8000` | volumeA | volumeA |
| 69 | `0x43A3000` | `0x43AA000` | `0x7000` | volumeA | volumeA |
| 70 | `0x2E85000` | `0x2E89000` | `0x4000` | volumeA | volumeA |
| 71 | `0x2E8C000` | `0x2E90000` | `0x4000` | volumeA | volumeA |
| 72 | `0x35A5000` | `0x35A9000` | `0x4000` | volumeA | volumeA |
| 73 | `0x35AC000` | `0x35B0000` | `0x4000` | volumeA | volumeA |
| 74 | `0x1A3000` | `0x1A6000` | `0x3000` | volumeA | volumeA |
| 75 | `0xA3000` | `0xA5000` | `0x2000` | HDR1 | HDR1 |
| 76 | `0xA6000` | `0xA8000` | `0x2000` | volumeA | volumeA |
| 77 | `0x287000` | `0x289000` | `0x2000` | volumeA | volumeA |
| 78 | `0x2799000` | `0x279B000` | `0x2000` | volumeA | volumeA |
| 79 | `0x27A0000` | `0x27A2000` | `0x2000` | volumeA | volumeA |
| 80 | `0x3A71000` | `0x3A73000` | `0x2000` | volumeA | volumeA |
| 81 | `0x82C3000` | `0x82C5000` | `0x2000` | payload(post-firstburn) | payload(post-firstburn) |
| 82 | `0x0` | `0x1000` | `0x1000` | header | header |
| 83 | `0xAA000` | `0xAB000` | `0x1000` | volumeA | volumeA |
| 84 | `0x238000` | `0x239000` | `0x1000` | volumeA | volumeA |
| 85 | `0x23F000` | `0x240000` | `0x1000` | volumeA | volumeA |
| 86 | `0x26D000` | `0x26E000` | `0x1000` | volumeA | volumeA |
| 87 | `0x274000` | `0x275000` | `0x1000` | volumeA | volumeA |
| 88 | `0x280000` | `0x281000` | `0x1000` | volumeA | volumeA |
| 89 | `0x283000` | `0x284000` | `0x1000` | volumeA | volumeA |
| 90 | `0x28A000` | `0x28B000` | `0x1000` | volumeA | volumeA |
| 91 | `0x28F000` | `0x290000` | `0x1000` | volumeA | volumeA |
| 92 | `0x2A9000` | `0x2AA000` | `0x1000` | volumeA | volumeA |
| 93 | `0x2AB000` | `0x2AC000` | `0x1000` | volumeA | volumeA |
| 94 | `0x2AD000` | `0x2AE000` | `0x1000` | volumeA | volumeA |
| 95 | `0x2B0000` | `0x2B1000` | `0x1000` | volumeA | volumeA |
| 96 | `0x2B2000` | `0x2B3000` | `0x1000` | volumeA | volumeA |
| 97 | `0x2B4000` | `0x2B5000` | `0x1000` | volumeA | volumeA |
| 98 | `0x2688000` | `0x2689000` | `0x1000` | volumeA | volumeA |
| 99 | `0x3080000` | `0x3081000` | `0x1000` | volumeA | volumeA |
| 100 | `0x3A61000` | `0x3A62000` | `0x1000` | volumeA | volumeA |
| 101 | `0x4DC2000` | `0x4DC3000` | `0x1000` | volumeA | volumeA |
| 102 | `0x4DC8000` | `0x4DC9000` | `0x1000` | volumeA | volumeA |
| 103 | `0x4DCC000` | `0x4DCD000` | `0x1000` | volumeA | volumeA |
| 104 | `0x4DD1000` | `0x4DD2000` | `0x1000` | volumeA | volumeA |
| 105 | `0x4DD5000` | `0x4DD6000` | `0x1000` | volumeA | volumeA |
| 106 | `0x4DDB000` | `0x4DDC000` | `0x1000` | volumeA | volumeA |
| 107 | `0x82A3000` | `0x82A4000` | `0x1000` | volumeB | volumeB |

### 4.6 Reading (1.30 → 2.00)

**Piecewise re-layout of volume A + block-level rebuild of the post-firstburn
payload.** Three statements, each backed by a different measure:

1. Volume A's *content* is largely the same: 88.6 % of its unique non-fill
   blocks appear in 2.00, and 99.97 % of those at a different offset. The
   largest single unchanged run is 33.5 MB, moved by exactly `+0x7000`.
2. There is **no single uniform shift**: the re-layout uses at least five
   delta regimes (`+0x6000`, `+0x7000`, `+0x969000`, a `+0xA0xxxx–+0xA4xxxx`
   family, and `-0x5A000`), and the best global shift covers 37.90 % of non-fill
   bytes (49.26 % inside volume A) — see §5.
3. The 26.6 MiB post-firstburn payload is **not** preserved at 4 KiB
   granularity (5,903 of 5,905 blocks absent from 2.00) although 2,842 of its
   2,950 distinct printable strings are present, at a spread of deltas. The
   bytes adjacent to a shared string differ, e.g. the same
   `@ZN6icatch4base9TProperty4initINS_6plugi…` string at 1.30 `0x9AC01F3` and
   2.00 `0x9CCFE73`, with `403cd0c3400000000058c0c2…` before it in 1.30 and
   `40bcccce4000000000a875cd…` in 2.00. String table shared, neighbouring words
   changed. **Mechanism UNPROVEN** (rebuild vs re-serialisation); see §6.

---

## 5. H7 verdict — re-layout vs regeneration (1.30 → 2.00)

Hypothesis H7 as recorded: *"2.00 is a full payload regeneration vs a re-layout
of 1.30"*, to be tested by whether a near-uniform offset shift aligns the two.
Candidate anchor from T-001: plaintext strings at `+0x7000`.

### 5.1 Anchor verification (done independently, not inherited)

`SIDC_MANUFACTURER = "FUJIFILM"` (byte offset of the match start, `grep -a -b`):

| File | Offset | Delta vs 1.01 |
|---|---|---|
| 1.01 | 2,748,509 (`0x29F05D`) | — |
| 1.20 | 2,748,509 (`0x29F05D`) | 0 |
| 1.30 | 2,748,509 (`0x29F05D`) | 0 |
| 2.00 | 2,777,181 (`0x2A60DD`) | **+0x7000** |

T-001's quoted offsets (`0x29F884` in 1.01/1.20/1.30, `0x2A6884` in 2.00) fall
inside the `FUJIFILM"` value of the *second* `SIDC_MANUFACTURER` line and give
**`+0x7000`** exactly. An independent anchor at the match start of that same
string (2,748,509 = `0x29F05D`; 2,777,181 = `0x2A60DD` in 2.00) gives the same
`+0x7000`, so two different byte positions in the same record agree. Note this
anchor is inside **volume A**, not the payload — the `+0x7000` shift is a
volume-A property.

### 5.2 Sub-tests

| # | Test | Result | Verdict |
|---|---|---|---|
| H7-a | *Any single* constant delta aligns most content (≥ 50 % of non-fill bytes) | best delta `+0x7000`: **37.90 %** of non-fill bytes over the whole common range; 49.26 % within volume A; next best `+0x6000` 6.64 %; `+0x969000` 5.29 % | **FAIL** — no near-uniform shift |
| H7-b | 1.30 content is preserved in 2.00 (moved, not regenerated) | 20,337/28,828 unique non-fill blocks (**70.5 %**) found in 2.00; 99.2 % of them at a different offset; 82.6 MB moved vs 0.70 MB in place | **PASS** — re-layout, not regeneration, for the bulk |
| H7-c | The post-firstburn payload is regenerated at 4 KiB granularity | 5,903/5,905 payload blocks absent from 2.00 (0.03 % retained); 2,842/2,950 payload strings retained | **PASS** for "regenerated at block level", with string table shared |
| H7-d | T-001's `+0x7000` anchor is real | verified: 2,748,509 → 2,777,181 = `+0x7000` | **PASS** |

### 5.3 Verdict

**H7 = FAIL as a two-way choice.** Neither horn survives:

* **regeneration: falsified** for the bulk. 70.5 % of 1.30's content blocks
  (82.6 MB) reappear byte-identically in 2.00, and 99.2 % of those are simply
  moved. A full payload regeneration would not preserve 33.5 MB as one
  contiguous unchanged run.
* **near-uniform shift: falsified.** Over the whole common range no single delta
  exceeds **37.90 %** of non-fill bytes (49.26 % inside volume A), and at least
  five distinct delta regimes exist, all inside volume A.

**Correct statement of the relationship (supported):** 2.00 is a *piecewise
re-layout* of 1.30 — the 120 MiB resource volume is re-packed with largely the
same file contents in new positions, while the post-`firstburn` payload
(26.6 MiB) is rebuilt at 4 KiB granularity with its printable-string table
preserved. File-wide, 34.78 MB of 1.30 content is not found anywhere in 2.00 and
47.53 MB of 2.00 content is not found in 1.30 (§4.3); those figures are not
attributable to individual named files here.

**Same treatment, more briefly:**

| Pair | Uniform shift? | In-place? | Verdict |
|---|---|---|---|
| 1.01 → 1.20 | no. Best delta `+0x0` = 60.04 % of non-fill bytes; payload-tail deltas spread over `+0x165FFC…+0x1674B9` (5.3 KB) | yes, dominant: 22,079 of 22,764 volume-A blocks in place | **in-place change + payload-tail re-layout/append** |
| 1.20 → 1.30 | no. `+0x0` = 55.45 %; small `+0x2000`/`+0x3000` insertions; payload deltas `−0x17AB4…−0x19F50` | yes, dominant: 20,252 of 22,755 volume-A blocks in place | **in-place change + small local insertions** |
| 1.30 → 2.00 | no (≥5 regimes; best single 37.90 %) | **no** — 99.2 % of matched content moved | **piecewise re-layout + payload rebuild** |

---

## 6. What these numbers do NOT establish

* **No feature attribution.** No changed range is claimed to implement, fix or
  add anything. Release notes were not consulted, and a byte range has no
  established meaning here.
* **The payload mechanism is UNPROVEN.** "Rebuilt / re-serialised" is a
  description of the measurement (string table shared, 4 KiB windows not) — not
  a claim about compilation, linking or encryption. Two observations bound it:
  a byte-histogram entropy estimate over the payload region (sampled every 7th
  byte) is 7.05–7.35 bits/byte (1.01: 7.345, 1.20: 7.052, 1.30: 7.059,
  2.00: 7.106), **below** ciphertext-like values, and C++
  mangled names / path strings are readable and shared. Straight encryption of
  the whole payload is therefore **not supported**, but a transform inside the
  payload is not excluded.
* **Volume-A changes are not attributed to files.** No FAT parse, no root
  directory listing, no extraction was performed here. "Volume A re-packed" is
  a statement about 4 KiB block positions, not about `RO_RES`/`USER_RES` files.
* **The trailer's 256-byte blob is not interpreted** (it differs in every
  version; its meaning is out of scope and remains UNKNOWN).
* **`0x1FC`, the `0x1C` branch-table target, and the `firstburn` numbers are
  not interpreted.** One observation is recorded for later work: the first
  **1,940 bytes** at the `0x1C` target are byte-identical in all four images
  even though the target moves by `+0x160000` / `−0x20000` / `+0x160000`
  (1.01→1.20→1.30→2.00; pairwise prefixes are 1,949/1,949/1,940/1,940). Stable
  structure at a moving offset — no ISA claim, that is T-005.
* **No in-file version identifier exists**, so nothing here can be dated from
  bytes; labels are owner provenance.

---

## 7. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
sh scripts/version-diff/run-all.sh                 # writes evidence-log.txt + diff-*.txt
python3 scripts/version-diff/fpdiff.py diff \
    firmware/original/1.30/FPUPDATE.DAT firmware/original/2.00/FPUPDATE.DAT --top 0
python3 scripts/version-diff/fpdiff.py mapblocks \
    firmware/original/1.30/FPUPDATE.DAT firmware/original/2.00/FPUPDATE.DAT --top 12
python3 scripts/version-diff/fpdiff.py anchors \
    firmware/original/1.30/FPUPDATE.DAT firmware/original/2.00/FPUPDATE.DAT --min-run 64
python3 scripts/version-diff/fpdiff.py shift \
    firmware/original/1.30/FPUPDATE.DAT firmware/original/2.00/FPUPDATE.DAT \
    --delta 0x0,0x6000,0x7000,0x969000,0x20fc80,0xa40000
```

Full M1 reports: `research/version-diff/diff-<A>-<B>.txt`.
Full command log with all versions: `research/version-diff/evidence-log.txt`.

---

## 8. Next experiment (single best)

**Rolling-hash (content-defined) alignment of the post-`firstburn` payload,
1.30 vs 2.00.** It is the one region where this report's two instruments
disagree (0.0 % 4 KiB block retention, 96 % distinct-string retention), and
that ambiguity is exactly the "regenerated vs finely re-laid-out" question.
A shift-invariant chunker (average 4 KiB, min 1 KiB, max 64 KiB over a
deterministic gear hash) would answer whether the payload consists of many
small moved pieces (→ fine-grained re-layout, H7-b extended to the payload) or
of contiguous new bytes with an embedded shared string table (→ rebuild). It is
read-only, needs no extraction, and cannot be confused by non-4096-multiple
shifts, which is the documented limitation of the block method here.
*Runner-up (needs T-007's read-only FAT parse):* join the volume-A block map to
cluster→file assignments to state which named `RO_RES`/`USER_RES` entries
changed between 1.30 and 2.00.
