# FPUPDATE.DAT — container map (Fujifilm X half / X-HF1)

**Task:** T-001 · **Owner:** firmware-container · **Date:** 2026-11-11
**Scope:** read-only structural analysis of the four owner-supplied update images.
No bytes were executed, disassembled, decrypted, or extracted. No file under
`firmware/original/` was modified.

---

## 0. Confidence legend (per `AGENTS.md`)

| Grade | Meaning in this document |
|---|---|
| **CONFIRMED** | Value read directly from the file, plus an independent arithmetic or cross-version identity that would break if the interpretation were wrong. Exact range given. |
| **PROVISIONAL** | Best-supported reading, but only one line of evidence, or the semantic label (not the bytes) is a judgement call. Falsifiable test named. |
| **UNKNOWN** | Bytes observed, meaning not established. No guess substituted. |
| **DETECTED** | A byte signature matched. Explicitly **not** proof that such an object is present. |

A "CONFIRMED" grade here means *confirmed for the four files listed below*. It is
not a statement about any other Fujifilm product.

---

## 1. Inventory (re-verified, not trusted from the task brief)

| Path | Bytes | Hex | SHA-256 | `SHA256SUMS` |
|---|---|---|---|---|
| `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | `0x9abce8a` | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` | OK |
| `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 | `0x9c2478a` | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` | OK |
| `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 | `0x9c0ce6a` | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` | OK |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `0x9e1d66a` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | OK |

All four hashes match both the coordinator manifest and the on-disk `SHA256SUMS`
(`shasum -a 256 -c` → 4× `OK`). **No mismatch to report.**

### Version-label status: **PROVISIONAL**

Directory names `1.01 / 1.20 / 1.30 / 2.00` are owner-supplied. I searched all
four files for in-file version evidence and found **none that identifies a
release**:

* `SIDC_DEVICE_VERSION = "01.00"` and `VISION_ID = "1.00"` (e.g. 1.01 @ `0x29f884`)
  are **template/configuration strings**, byte-identical in spirit across all
  versions → they describe the device's USB/PTP descriptor template, not the
  release.
* `0.001.000` appears in the trailer of 1.20, 1.30 **and** 2.00 (see §6) → a
  *container-format* version, not a firmware release.
* `ver1.0`, `ver1.1`, `ver1.2`, `version 1.3`, `version 1.4` occur in all four
  files identically → third-party library version strings.
* The `firstburn` text block (§5.6) carries per-version numbers, but they are
  not recognisable as `1.01/1.20/1.30/2.00`.

**Therefore the four directory labels must stay PROVISIONAL.** What *is*
confirmed is that the four files are distinct builds in chronological-looking
order (1.01 is the only one without a trailer, and 2.00 shares almost no payload
bytes with the others).

---

## 2. Top-level layout

The file is a **512-byte header followed by a flat, absolute-offset flash image**.
The header is not a partition table with lengths; it is a table of **six 32-bit
little-endian absolute offsets** pointing at named structures. Sizes are carried
*inside* those structures (a FAT16 BPB, a record count).

```
0x00000000 +--------- 0x200-byte container header ("SUNP BURN FILE") ---------+
0x00000200 | boot/loader code, 666,112 bytes, IDENTICAL in all 4 versions      |
0x000A2C00 | "SUNP BURN HDR 1"  — medium geometry (0x81 bytes used, 4K slot)   |
0x000A3C00 | "SUNP BURN HDR 2"  — opaque 256-byte blob + volume-A boot sector |
0x000A3D20 | FAT16 volume A, size 0x7800000 (120 MiB)  [ends 0x78A3D20]        |
0x078A3D20 | FAT16 volume B, size 0x0A00000 (10 MiB)   [ends 0x82A3D20]        |
0x082A3D20 | "firstburn" ASCII block, then high-entropy payload                 |
0x08D43D20 | branch table, ISA NOT claimed — header field 0x1C target          |
0x09ABBF20 | "SUNP BURN HDR 3"  — component name list (19 or 21 × 0x70)         |
0x09ABC790 | "DRAMPAR3V" block, 0x6FA bytes                                    |
0x09ABCE8A | end of content = header field 0x10 (1.01 has no trailer)           |
   +0x500  | optional 0x500-byte trailer, present in 1.20 / 1.30 / 2.00        |
```

All offsets above are **absolute file offsets**. Ranges are `[start, end)`,
end-exclusive.

**Important caveat on the diagram:** everything up to `0x82A3D20` is at the *same*
offset in all four versions, but every structure after that point moves because
the payload between `0x82A3D20` and HDR3 changes size. Per-version values:

| Structure | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---|---|---|---|
| HDR3 (`0x24`) | `0x9ABBF20` | `0x9C23320` | `0x9C0B920` | `0x9E1C120` |
| DRAMPAR3V (`0x28`) | `0x9ABC790` | `0x9C23B90` | `0x9C0C270` | `0x9E1CA70` |
| content length (`0x10`) / trailer start | `0x9ABCE8A` | `0x9C2428A` | `0x9C0C96A` | `0x9E1D16A` |
| `0x1C` pointer target | `0x8D43D20` | `0x8EA3D20` | `0x8E83D20` | `0x8FE3D20` |
| file size | `0x9ABCE8A` | `0x9C2478A` | `0x9C0CE6A` | `0x9E1D66A` |

The diagram's values are the 1.01 ones.

---

## 3. The 512-byte container header — `[0x000, 0x200)` = `[0, 512)`

Observed content (identical layout in all four files; only the values at
`0x10, 0x1C, 0x20, 0x24, 0x28, 0x1FC` differ):

| Range (hex) | Range (dec) | Bytes observed (1.01) | Interpretation | Grade |
|---|---|---|---|---|
| `[0x000,0x010)` | `[0,16)` | `53 55 4e 50 20 42 55 52 4e 20 46 49 4c 45 00 00` = `"SUNP BURN FILE\0\0"` | ASCII container identifier | **CONFIRMED** |
| `[0x010,0x014)` | `[16,20)` | `8a ce ab 09` → LE `0x09abce8a` = 162,254,474 | u32: content length (excludes trailer) | **CONFIRMED** (relation), PROVISIONAL (label) |
| `[0x014,0x018)` | `[20,24)` | `00 2c 0a 00` → `0x000a2c00` = 666,624 | u32: absolute offset of HDR1 | **CONFIRMED** |
| `[0x018,0x01C)` | `[24,28)` | `00 3c 0a 00` → `0x000a3c00` = 670,720 | u32: absolute offset of HDR2 | **CONFIRMED** |
| `[0x01C,0x020)` | `[28,32)` | `20 3d d4 08` → `0x08d43d20` = 148,127,008 | u32: absolute offset of a structure starting with a branch table | **CONFIRMED** (offset) / **UNKNOWN** (purpose) |
| `[0x020,0x024)` | `[32,36)` | `20 3d 2a 08` → `0x082a3d20` = 136,985,888 | u32: absolute offset of the `firstburn` text block | **CONFIRMED** |
| `[0x024,0x028)` | `[36,40)` | `20 bf ab 09` → `0x09abbf20` = 162,250,528 | u32: absolute offset of HDR3 | **CONFIRMED** |
| `[0x028,0x02C)` | `[40,44)` | `90 c7 ab 09` → `0x09abc790` = 162,252,688 | u32: absolute offset of DRAMPAR3V | **CONFIRMED** |
| `[0x02C,0x1FC)` | `[44,508)` | 464 × `0x00` | zero padding | **CONFIRMED** |
| `[0x1FC,0x200)` | `[508,512)` | `de 0a a5 17` → LE `0x17a50ade` | u32 of unknown function | **UNKNOWN** |

### 3.1 Why "offset table" beats the alternatives

* **Not padding / not a size table.** Every one of the six values, in every one
  of the four files, lands on a position that either begins with a printable
  `"SUNP BURN …"` / `"DRAMPAR3V"` / `"firstburn"` identifier or begins a branch
  table. A random or size field would not do that 24 times out of 24.
* **Not big-endian.** Read as BE the values are `0x8aceab09`, `0x8a42c209`,
  `0x6ac9c009`, `0x6ad1e109` — all ≈ 1.79–2.33 × 10⁹, i.e. far beyond the file
  length in every case. Only the LE reading is in range for all six fields in
  all four files.
* **Not a filesystem superblock.** A FAT/ext superblock would place its own magic
  at `0x00` and geometry at fixed offsets; here `0x00` is a product string and the
  six fields are monotonic-ish absolute offsets that move between versions
  (e.g. `0x24` = 162,250,528 → 165,789,984).

### 3.2 Field `0x10` — content length, excluding the trailer

| Version | `0x10` value | File size | Difference | Trailer present? |
|---|---|---|---|---|
| 1.01 | 162,254,474 (`0x9abce8a`) | 162,254,474 | **0** | no |
| 1.20 | 163,725,962 (`0x9c2428a`) | 163,727,242 | **0x500** (1280) | yes |
| 1.30 | 163,629,418 (`0x9c0c96a`) | 163,630,698 | **0x500** (1280) | yes |
| 2.00 | 165,794,154 (`0x9e1d16a`) | 165,795,434 | **0x500** (1280) | yes |

Independently, in 1.20/1.30/2.00 the region `[0x10, EOF)` is a self-contained
structure whose own `u32` at `T+0x134` and `T+0x150` **equals `T` itself** (§6).
Two different fields agreeing on `T` is why the label is PROVISIONAL-but-strong
rather than a guess.

---

## 4. HDR1 — `[0xA2C00, …)`, "medium geometry"

`0xA2C00` = 666,624. Slot appears to be 4 KiB (`0xA3C00 − 0xA2C00 = 0x1000`), of
which **0x81 bytes are non-zero**.

| Rel. offset | Abs. (1.01) | Bytes | LE u32 | Interpretation | Grade |
|---|---|---|---|---|---|
| `+0x00` | `0xA2C00` | `"SUNP BURN HDR 1\0"` | — | block identifier | **CONFIRMED** |
| `+0x20` | `0xA2C20` | `05 00 00 00` | 5 | unknown small integer | **UNKNOWN** |
| `+0x40` | `0xA2C40` | `ff ff ff ff` | 0xFFFFFFFF | unknown sentinel | **UNKNOWN** |
| `+0x74` | `0xA2C74` | `00 00 80 07` | 0x07800000 = 125,829,120 | **= volume A size, exactly** | **CONFIRMED** |
| `+0x78` | `0xA2C78` | `00 00 a0 00` | 0x00A00000 = 10,485,760 | **= volume B size, exactly** | **CONFIRMED** |
| `+0x7C` | `0xA2C7C` | `00 00 00 04` | 0x04000000 = 67,108,864 | a 64 MiB figure; target **UNKNOWN** | **UNKNOWN** |
| `+0x80` | `0xA2C80` | `01 00 00 00` | 1 | unknown | **UNKNOWN** |

Identical in **all four** versions (byte-for-byte, `0xA2C00–0xA2C80`).

**Why sizes and not offsets:** `0x07800000` and `0x00A00000` match the
`total_sectors × bytes_per_sector` product of the two FAT16 BPBs in the file
(§5), and `0xA3D20 + 0x07800000 == 0x78A3D20`, `0x78A3D20 + 0x00A00000 ==
0x82A3D20` — both of which are exactly where the `0xFF` erase fill stops (§7).
A field that is "an offset" would have to be > the file size in this position;
it is not.

---

## 5. The two FAT16 volumes (this is the core of the container)

### 5.1 HDR2 preamble — `[0xA3C00, 0xA3D20)`

`0xA3C00` = 670,720. Non-zero extent of the block is exactly 0x120 bytes before
the boot sector begins:

| Rel. | Abs. | Bytes | Interpretation | Grade |
|---|---|---|---|---|
| `+0x00` | `0xA3C00` | `"SUNP BURN HDR 2\0"` | block identifier | **CONFIRMED** |
| `+0x10` | `0xA3C10` | `02 00 00 00` | count = 2, meaning **UNKNOWN** | **UNKNOWN** |
| `+0x20` | `0xA3C20` | 256 bytes, high entropy, starts `4a 4c 4a 43 4b 4c 40 18 0f 13 16 1e 46 09 13 1d 14 44 1b 45 7a 7a 7a …` | opaque 256-byte blob | **UNKNOWN** |

The 256-byte blob is identical in all four files (verified at `+0x20…+0x120`;
e.g. `0xA3C20` vs `0xA3C20`, plus the second copy at `0xA3CA0`). It contains long
`0x7a` runs and a repeated 16-byte motif `4a4c4a434b4c4018 0f13161e4609131d 1444??45`,
so it is **not** random — it looks like a packed bit/table structure, not
ciphertext. Whether it is a signature, a key table, or compressed data is
**UNKNOWN**.

### 5.2 Volume A — `[0xA3D20, 0x78A3D20)`

`0xA3D20` = 671,008 → `0x78A3D20` = 126,500,128. Length `0x07800000` = 125,829,120.

Boot sector at `0xA3D20` decodes as a valid FAT16 BPB:

| BPB field | Offset in BS | Value |
|---|---|---|
| jump | `+0x00` | `e9 00 00` |
| OEM name | `+0x03` | `"ICATCH  "` |
| bytes/sector | `+0x0B` | 512 |
| sectors/cluster | `+0x0D` | 4 |
| reserved sectors | `+0x0E` | 1 |
| number of FATs | `+0x10` | 2 |
| root entries | `+0x11` | 512 |
| media descriptor | `+0x15` | `0xF8` |
| sectors/FAT | `+0x16` | 240 |
| sectors/track | `+0x18` | 63 |
| heads | `+0x1A` | 16 |
| hidden sectors | `+0x1C` | 63 |
| total sectors (32-bit) | `+0x20` | 245,760 → **125,829,120 bytes** |
| FS type string | `+0x36` | `"FAT16   "` |
| boot signature | `+0x1FE` | `55 AA` (abs. `0xA3F1E`) |

**Grade: CONFIRMED** that a FAT16-formatted region of exactly `0x07800000` bytes
starts at `0xA3D20`. Evidence chain (four independent facts agree):
1. the BPB parses with self-consistent FAT16 geometry;
2. `245,760 × 512 = 125,829,120 = 0x07800000`, matching HDR1 `+0x74`;
3. `0xA3D20 + 0x07800000 = 0x78A3D20`, and the `0xFF` erase fill inside volume A
   stops exactly at `0x78A3D20` in all four files;
4. a second, differently-geometried BPB starts exactly at `0x78A3D20`.

The FAT itself begins at `0xA3F20` (`0xA3D20 + 1 reserved sector × 512`) and the
values there (`0x0671, 0x0672, 0x0673 …` at `0xA4C00`) are consistent with a FAT
chain. Note `0xA3F20 > 0xA3C00 + 0x1000`, i.e. volume A physically continues past
the 4 KiB HDR2 slot — the HDR2 "slot" is not a container-in-container.

### 5.3 Volume B — `[0x78A3D20, 0x82A3D20)`

`0x78A3D20` = 126,500,128 → `0x82A3D20` = 136,985,888. Length `0x00A00000` = 10,485,760.

Second valid FAT16 BPB at `0x78A3D20`: OEM `"ICATCH  "`, bytes/sector 512,
sectors/cluster 2, reserved 1, FATs 2, root entries 512, media `0xF8`,
sectors/FAT 40, **total sectors (16-bit) = 20,480 → 10,485,760 bytes**,
FS type `"FAT16   "`, signature `55 AA` at `0x78A51E`.

**Grade: CONFIRMED** for the same four-part reason. `0x78A3D20 + 0x00A00000 =
0x82A3D20`, matching HDR1 `+0x78` and matching the end of the volume-B `0xFF`
fill, and matching header field `0x20`.

### 5.4 Why two volumes, and the A:/B: mapping — PROVISIONAL

HDR3 (§5.5) lists files under exactly two roots: `A:\RO_RES\…` and
`B:\USER_RES\…`. Volume A is 120 MiB and holds the read-only resources; volume B
is 10 MiB and holds user-interface resources. That A:→volume A and B:→volume B
is a **PROVISIONAL** inference from name-count vs. size plausibility — it is not
proved by the bytes. *Falsifiable test:* parse the FAT root directory of each
volume and check that the `RO_RES`/`USER_RES` directory entries exist in the
volume whose size matches.

---

## 5.5 HDR3 — the component name list

`0x24` points at HDR3. Structure:

```
+0x00  16 bytes  "SUNP BURN HDR 3\0"
+0x10  u32       record count  (19 for 1.01/1.20, 21 for 1.30/2.00)
+0x14  12 bytes  zero
+0x20  count × 0x70-byte records
```

**The stride is not guessed.** It follows from the identity
`HDR3 + 0x20 + count × 0x70 == offset(DRAMPAR3V)`:

| Version | HDR3 | count | `HDR3+0x20+n×0x70` | DRAMPAR3V | Result |
|---|---|---|---|---|---|
| 1.01 | `0x9ABBF20` | 19 | `0x9ABC790` | `0x9ABC790` | **MATCH** |
| 1.20 | `0x9C23320` | 19 | `0x9C23B90` | `0x9C23B90` | **MATCH** |
| 1.30 | `0x9C0B920` | 21 | `0x9C0C270` | `0x9C0C270` | **MATCH** |
| 2.00 | `0x9E1C120` | 21 | `0x9E1CA70` | `0x9E1CA70` | **MATCH** |

4/4 exact → **CONFIRMED**. (A wrong stride, e.g. 0x40 or 0x80, fails in all four.)

Record content: a NUL-terminated ASCII path starting at `+0x00`; **all remaining
bytes of the 112-byte record are zero in every record of every version**
(verified programmatically). **There is no offset, length, checksum, or hash
field in HDR3.** Grade **CONFIRMED** (observed zeros).

Records (1.01/1.20, count 19):

```
00 A:\RO_RES\COLD.BIN        07 A:\RO_RES\BPVIDEO3.BIN    14 A:\RO_RES\IQ\LSCIQ.BIN
01 A:\RO_RES\DEFTPXL0.BIN    08 A:\RO_RES\BPVIDEO4.BIN    15 A:\RO_RES\IQ\BOOTLSC.BIN
02 A:\RO_RES\DEFTPXL1.BIN    09 A:\RO_RES\VIDEOPIX0.BIN   16 B:\USER_RES\UIBTGPS.BIN
03 A:\RO_RES\BPCAP.BIN       10 A:\RO_RES\VIDEOPIX1.BIN   17 B:\USER_RES\UIBTRES.BIN
04 A:\RO_RES\BPVIDEO0.BIN    11 A:\RO_RES\VIDEOPIX2.BIN   18 B:\USER_RES\UIDATA.BIN
05 A:\RO_RES\BPVIDEO1.BIN    12 A:\RO_RES\VIDEOPIX3.BIN
06 A:\RO_RES\BPVIDEO2.BIN    13 A:\RO_RES\VIDEOPIX4.BIN
```

1.30 and 2.00 add:

```
19 B:\USER_RES\LOG_DSC0.BIN
20 B:\USER_RES\LOG_FMT0.BIN
```

The HDR3 byte-region hashes are identical between 1.01/1.20
(`sha256 fa086c85…36bb`, 2,160 bytes) and between 1.30/2.00
(`sha256 7cd46e1e…2ff3`, 2,384 bytes) — i.e. the *list* changed at 1.30 and then
did not change again. This is the only place in the file where a release-level
difference is a clean, small, human-readable delta.

**One unexplained anomaly:** record 03 (`BPCAP.BIN`) has two non-zero bytes `0x49
0x4e` (`"IN"`) at record offsets `+0x14/+0x15`, i.e. immediately after the
19-byte path plus NUL. This occurs identically in all four versions. Most likely
a generator artefact (a longer previous name rewritten in place). **UNKNOWN**,
cosmetic. *Falsifiable test:* find the same table generator in the code path and
inspect its name-buffer handling.

### 5.6 `firstburn` block — `[0x82A3D20, …)`

Header field `0x20` points at `0x82A3D20` = 136,985,888, exactly the end of
volume B. Content is a NUL-terminated ASCII block:

| Version | Text |
|---|---|
| 1.01 | `firstburn\n2170928\n8433915\n2490368\n33554432\n` |
| 1.20 | `firstburn\n2170872\n8185766\n4194304\n33554432\n` |
| 1.30 | `firstburn\n2170880\n8104968\n4194304\n33554432\n` |
| 2.00 | `firstburn\n2084976\n9497344\n4194304\n33554432\n` |

`33554432 = 0x2000000` (32 MiB) and `4194304 = 0x400000` in 1.20+;
`2490368` in 1.01. Meaning **UNKNOWN**. These are the only per-version numeric
values in a plaintext, human-readable position, which makes them the best
candidate for a build/release identifier — but they do not map onto
`1.01/1.20/1.30/2.00` in any obvious way, so they do **not** upgrade the version
labels.

### 5.7 DRAMPAR3V — `[0x9ABC790, 0x9ABCE8A)` (1.01)

Length `0x6FA` = 1,786 bytes, ending exactly at header field `0x10` (1.01) or at
the trailer start (1.20+). Starts `"DRAMPAR3V"` followed by packed binary. Three
`DRAMPAR3` records appear at rel. `+0x000`, `+0x366`, `+0x38E`. Content is
**identical in all four versions** (same offsets relative to the block).
Interpretation: DRAM timing/parameter data. **PROVISIONAL** (label is a strong
ASCII hint; the encoding is unparsed).

---

## 6. Trailer — `[T, T+0x500)`, present only in 1.20 / 1.30 / 2.00

`T = header field 0x10`. Layout is byte-identical in structure across all three
trailers:

| Rel. | Abs. (1.20) | Length | Content | Grade |
|---|---|---|---|---|
| `+0x000` | `0x9C2428A` | 256 | high-entropy blob, `04 62 e2 30 c9 b1 78 52 …` | **UNKNOWN** |
| `+0x100` | `0x9C2438A` | 32 | exactly `20 1f 1e … 02 01` (descending 32…1) | **UNKNOWN** |
| `+0x120` | `0x9C243AA` | 16 | `"0.001.000\0\0\0\0\0\0\0"` | **CONFIRMED** (string) |
| `+0x130` | `0x9C243BA` | 4 | 0 | UNKNOWN |
| `+0x134` | `0x9C243BE` | 4 | `T` (self-referential) | **CONFIRMED** |
| `+0x138` | `0x9C243C2` | 4 | 1 | UNKNOWN |
| `+0x150` | `0x9C243DA` | 4 | `T` (again) | **CONFIRMED** |
| `+0x154` | `0x9C243DE` | 4 | 256 | **CONFIRMED** |
| `+0x158` | `0x9C243E2` | 4 | 1 | UNKNOWN |
| `+0x15C` | `0x9C243E6` | 4 | 1 | UNKNOWN |
| `+0x170` | `0x9C243FA` | 4 | 1 | UNKNOWN |
| `+0x174` | `0x9C243FE` | 908 | all zero | **CONFIRMED** |

Trailer SHA-256 values:
* 1.20 `94b77dfa802f91601bcdde30e0d676ee50d4ea5c800ea19721ec0e473c3a688d`
* 1.30 `501c6fbfd6e2ba9cecbd8275841cdff7668da6aaebc8d43852c24606b3fea7b2`
* 2.00 `5dba09a03aa61629638f6a861da21910d83674777a86dd222c29af6ebb9d69c3`

### 6.1 What the 256-byte blob is NOT (negative results, all tested)

I tested the natural "it's a hash" hypothesis and it **failed**:

| Test | Result |
|---|---|
| `sha256([0, T))` = first 16 or last 16 bytes of blob | **FAIL** |
| `sha256([0x200, T))` = first 16 or last 16 bytes of blob | **FAIL** |
| `md5` / `sha1` of either range matched blob prefix/suffix | **FAIL** |
| `crc32` / `adler32` of either range matched any blob word | **FAIL** |

So the blob is **not** a plain digest of the preceding content. Remaining
candidates: a 2048-bit asymmetric signature, a MAC over a range I have not
identified, or ciphertext. Its big-endian integer bit length is 2043/2048/2048,
i.e. consistent with (but not proof of) a 2048-bit RSA signature. **No public key
is available and this analysis did not attempt to verify or forge it.**

The 32-byte `0x20…0x01` descending sequence is not a plausible signature body;
it reads like a fixed placeholder or an index table. It appears **only** in the
trailer (no other occurrence in any file).

**1.01 has no trailer at all** and its content ends with DRAMPAR data at EOF.
This is the single clearest structural difference between 1.01 and the rest, and
is a better "is this a later packaging format" signal than any string.

---

## 7. Region occupancy: erase fill and entropy

### 7.1 `0xFF` erase fill (exact, from `runs`)

| Version | Range | Length | Fill |
|---|---|---|---|
| 1.01 | `[0x665B720, 0x78A3D20)` | 19,170,816 | `0xFF` |
| 1.01 | `[0x78B3120, 0x82A3D20)` | 10,423,296 | `0xFF` |
| 1.20 | `[0x6652720, 0x78A3D20)` | — | `0xFF` |
| 1.30 | `[0x6655F20, 0x78A3D20)` | — | `0xFF` |
| 2.00 | `[0x7095F20, 0x78A3D20)` | 8,445,440 | `0xFF` |
| 2.00 | `[0x78B3920, 0x82A3D20)` | 10,421,248 | `0xFF` |
| 2.00 | `[0x84C0D8B, 0x86C3D20)` | 2,109,333 | `0x00` |

Both `0xFF` runs terminate **exactly** on the two volume boundaries
(`0x78A3D20`, `0x82A3D20`). This is the second independent confirmation of the
volume sizes: a 120 MiB region and a 10 MiB region that are partly used and
otherwise left in raw NAND-erased (`0xFF`) state. **CONFIRMED**.

The used/unused split inside volume A moves between versions
(`0x665B720` → `0x7095F20`), which is expected for a filesystem image of varying
content. Note it is *not* evidence of compression.

### 7.2 Coarse entropy (1 MiB windows, bits/byte, max 8.00)

`1.01`:

```
0x000000 5.52 | 0x100000 1.72 | 0x200000 3.40 | 0x300000..0x2100000 ≈ 7.92–7.96 (uniform)
0x2200000 5.45 | 0x2300000 7.56 | 0x2400000 5.37 | 0x2500000 3.88 | … mixed 3.1–7.1 …
0x3F00000 7.97 | 0x4000000..0x4100000 7.96 | 0x4200000 7.55 | … mixed …
0x6700000..0x8100000 ≈ 0.00 (single byte) | 0x8200000 3.13 | 0x8300000 7.99
0x8D00000 6.47 | … 5.8–6.8 … | 0x9A00000 4.65
```

`2.00` is the same shape with the low-entropy trough shifted later
(`0x7100000…`) and an extra high-entropy span `0x9B00000–0x9E00000`.

Interpretation, deliberately cautious:

* A long **≈7.92 bits/byte plateau** spanning `0x300000–0x2100000` (≈29 MiB) in
  every version. 7.92 is *below* the 7.99+ expected of ciphertext or of a good
  compressor on random input, and the plateau value repeats to two decimals
  across ~28 consecutive windows in all four files. That pattern is more
  consistent with a **fixed-position scrambling / bit-packing of structured
  data** than with a fresh encryption of each version. **PROVISIONAL.**
* `0x100000–0x2FFFFF` is **low** entropy (1.72–3.40) and contains plaintext
  INI-style and C strings (`SIDC_MANUFACTURER = "FUJIFILM"` at `0x29F884`).
  So the front of the payload is **not** encrypted. **CONFIRMED** (strings are
  readable at those offsets).
* The mid-file `3.1–7.1` mixed entropy plus readable path strings
  (`A:\RO_RES\WAV\SHUTTER.WAV` etc.) is consistent with a directory/asset region,
  **PROVISIONAL**.

I did **not** find any region whose entropy screams "single compressed stream"
(e.g. a clean 7.999 block with a matching header). No decompression was
attempted.

### 7.3 Cross-version identity (1 MiB granularity)

| Pair | Identical 1 MiB windows | Largest identical runs |
|---|---|---|
| 1.01 vs 1.20 | 124/154 | `[0x200000,0x6300000)`, `[0x6700000,0x8200000)` |
| 1.01 vs 1.30 | 114/154 | `[0x200000,0x5A00000)`, `[0x6700000,0x7800000)`, `[0x7900000,0x8200000)` |
| 1.20 vs 1.30 | 115/156 | `[0x200000,0x5A00000)`, `[0x6700000,0x7800000)`, `[0x7900000,0x8200000)` |
| 1.01 vs 2.00 | 16/154 | only erased/`0xFF` regions |
| 1.30 vs 2.00 | 18/156 | `[0x7100000,0x8200000)`, `[0x8500000,0x8600000)` |

And the **boot/loader region `[0x200, 0xA2C00)` (666,112 bytes) is byte-identical
in all four versions** — `sha256 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`.
**CONFIRMED.**

This is a strong statement about *what changes*: the container scaffolding is
stable, the 650 KiB loader is frozen, and 2.00 replaced essentially the whole
post-`0x200000` payload. Handing this to T-004 as a starting constraint (see §9,
hypothesis H3).

---

## 8. Signature / magic scan — detections only, most of them negative

Scanned signatures: gzip, zip, xz, 7z, bzip2, zstd, lz4, PNG, JPEG(JFIF/EXIF),
GIF, TIFF(LE/BE), ELF, uImage, DTB, FAT12/16/32 strings, RIFF, PDF, FLAC, Ogg,
`SUNP`, `ICAT`.

**Meaningful hits** (all corroborated by a structure, not by the magic alone):

| Signature | Offset(s) | Why it is meaningful |
|---|---|---|
| `SUNP ` | `0x0`, `0x947xx` (string pool), `0xA2C00`, `0xA3C00`, `0x9ABBF20` | each is a header the offset table points at, or a literal in the updater's string pool |
| `ICAT ` | `0x9470B`, `0x9473A`, `0x9478B`, `0x8D82FB0`, … | string pool contains `"ICAT BURN FILE"`, `"ICAT BURN HDR 2"`, `"ICAT BURN HDR 3"` |
| `FAT16   ` | `0xA3D56`, `0x78A3D56` | exactly BPB offset `+0x36` from the two confirmed boot sectors |
| `DRAMPAR3V` | `0x9ABC790` (+3 more) | pointer target |

**Negative results that matter** (documented so nobody re-derives them):

* `FAT16   ` also matches at `0x9E556` and `0x99E926E`, and `0x9E520` /
  `0x99E9278` looked like boot sectors. They are **not**: no `0x55AA` at +510,
  and the "BPB" fields are nonsense (bytes/sector = 0). These are string
  literals inside code. **FALSE POSITIVE — do not treat as volumes.**
* `PNG` matches **3,779** times in 1.01, `MZ` **1,361** times. Expected count for
  random data is < 1. Two PNG signatures at `0x4A13478` and `0x4A13590` are
  `0x118` apart — physically impossible for two real PNG files. The region's byte
  distribution is simply biased. **ALL of these are false positives.** A string
  or signature hit is not evidence of an embedded file here.
* `gzip` matches exactly once per file (`0x82C6ED3`) — *below* the random
  expectation of ~9.7, so likewise not evidence.
* `ELF`, `uImage`, `DTB`, `zip`, `xz`, `7z`, `zstd`, `lz4`, `PDF`, `FLAC`, `Ogg`
  produced **zero** matches. **No ELF/PE/uImage/DTB container was detected.**

**No encrypted-file magic, no archive magic, and no second-stage container magic
was found.** The container is not a zip/gzip/tar with a renamed extension.

---

## 9. Strongest hypotheses and their falsifiable tests

### H1 — "The file is a 512-byte `SUNP BURN FILE` header followed by a flat raw-flash image, with all sizes carried inside the pointed-to FAT16 BPBs."
**Status: PROVISIONAL-to-CONFIRMED.** Supported by 4/4 exact pointer/magic
agreement and 4/4 exact boundary agreement (`0xA3D20 + 0x7800000 = 0x78A3D20`,
`0x78A3D20 + 0xA00000 = 0x82A3D20`, both = end of `0xFF` fill).
*Falsifiable test:* mount/parse volume A's root directory using only the BPB at
`0xA3D20`. If a valid FAT16 root with `RO_RES` exists there, H1 is CONFIRMED. If
the FAT chain is inconsistent, H1 is FALSE.
*Cheaper test:* check whether `0xA3D20 + FAT_size×2 + root_dir_size` lands on a
cluster-aligned offset consistent with `sectors/cluster = 4`. Any offset error
falsifies.

### H2 — "The 0x500 trailer is an authenticity envelope: a 2048-bit signature over `[0, T)` plus a small metadata record."
**Status: PROVISIONAL.** 256-byte blob + length 256 recorded at `T+0x154` +
self-referential `T` at `T+0x134`/`T+0x150` is a coherent envelope. But the
plain-digest tests all **failed** (§6.1).
*Falsifiable test:* obtain the corresponding public key (from a second Fujifilm
update of a different model, or from the camera's own updater code) and verify
`RSA-2048(PK, blob) == expected padding || SHA-256/SHA-1([0,T))`. If verification
fails with a correctly extracted key, H2 is FALSE and the blob is opaque data.
*Do not brute-force; do not attempt to forge.*

### H3 — "2.00 is a full payload regeneration, not an incremental patch on 1.30."
**Status: PROVISIONAL.** 1.30↔2.00 share only 18/156 MiB windows and those are
all `0xFF`/erased or volume-B regions; 1.01↔1.30 share 88 MiB of payload.
*Falsifiable test:* align 1.30 and 2.00 on the plaintext strings at `0x29F884`
(1.01) / `0x2A6884` (2.00) — i.e. determine whether 2.00 has a uniform `+0x7000`
shift. If a constant shift explains most of the difference, H3 is FALSE (it is a
re-layout, not a regeneration).

### Lower-confidence item, deliberately not promoted

The bytes at `0x200` and at `0x8D43D20` look like 32-bit ARM branch tables
(`ce 00 00 ea`, `04 e0 4e e2`, `1e ff 2f e1`, `1f f0 7f f5`, repeated across 8
consecutive words with condition field `0xE`). This is **many** corroborating
patterns, not one ambiguous one, but **ISA identification is T-005's job and is
not claimed here.** Grade: **PROVISIONAL/DETECTED**. Falsifiable test for T-005:
confirm the branch-target arithmetic of `0xEA` instructions lands on in-range
instruction boundaries, and check for ARMv7-only encodings (`pld`, `movw/movt`)
with a real disassembler. Until then, no architecture claim in this document.

---

## 10. What this document does NOT claim

* No claim about CPU architecture, endianness, or instruction set (deferred to T-005).
* No claim about the SoC vendor. `SUNP`/`ICAT` are **format identifiers found in
  strings**, not proof of a silicon vendor.
* No claim that any decompression or decryption is possible.
* No claim that the trailer is or is not a valid signature.
* No claim about files inside the FAT volumes — none were extracted or listed.
* No claim about the semantic meaning of header fields `0x1C`, `0x1FC`, HDR1
  `+0x20/+0x40/+0x7C/+0x80`, HDR2 `+0x10`, or the `firstburn` numbers.

---

## 11. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# hashes + SHA256SUMS check
python3 scripts/firmware-format/fpupdate_inspect.py inventory \
        firmware/original/*/FPUPDATE.DAT

# header field table with both-endian readings and DERIVED checks
for v in 1.01 1.20 1.30 2.00; do
  python3 scripts/firmware-format/fpupdate_inspect.py header  firmware/original/$v/FPUPDATE.DAT
  python3 scripts/firmware-format/fpupdate_inspect.py blocks  firmware/original/$v/FPUPDATE.DAT
  python3 scripts/firmware-format/fpupdate_inspect.py hdr3    firmware/original/$v/FPUPDATE.DAT
  python3 scripts/firmware-format/fpupdate_inspect.py trailer firmware/original/$v/FPUPDATE.DAT
  python3 scripts/firmware-format/fpupdate_inspect.py runs    firmware/original/$v/FPUPDATE.DAT
done

# entropy profile
python3 scripts/firmware-format/fpupdate_inspect.py entropy \
        firmware/original/1.01/FPUPDATE.DAT --window 4194304

# signature scan (detections only)
python3 scripts/firmware-format/fpupdate_inspect.py magics firmware/original/1.01/FPUPDATE.DAT
```

The script never writes to disk; all output is stdout. Every read is
bounds-checked and a range that exceeds the file raises `BOUNDS ERROR`.

---

## 12. Verdict for this task

| Question | Verdict |
|---|---|
| "Header structure identified" | **PASS** |
| Component/partition table identified | **PASS** (name list at `0x24`; size-bearing BPBs reached from `0x14`/`0x18`) |
| Trailer identified | **PASS** (structure); **INCONCLUSIVE** (cryptographic meaning) |
| Compression / encryption status of the bulk payload | **INCONCLUSIVE** — no compressed or encrypted stream was proven; entropy is high but not maximal, and a 650 KiB plaintext code region plus plaintext strings exist |
| Version labels verified from file contents | **INCONCLUSIVE / FAIL** — no in-file release identifier found; keep labels PROVISIONAL |

No extraction was performed and none is requested here. If extraction is later
wanted, the safe first candidates and their exact ranges are listed in §5.2/§5.5;
that requires coordinator approval and an output path under `firmware/extracted/`.
