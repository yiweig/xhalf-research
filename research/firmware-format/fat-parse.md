# T-007 — in-filesystem FAT16 parse of `FPUPDATE.DAT` (read-only)

**Task:** T-007 on `research/task-board.md`, follow-up to T-001. **Question:** does the
validated container map hold end-to-end — starting only from the FAT16 BPBs at
`0xA3D20` (volume A) and `0x78A3D20` (volume B), do the FAT structures parse
consistently, and do the root directories contain `RO_RES` (A) and `USER_RES` (B) as
hypothesis H3 predicts?

**Authorization:** owner approved a **read-only, in-place parse** on 2026-11-11.
Extraction/copying of any component or volume bytes is **not** approved and was not
done. Nothing was executed, disassembled, or written outside `research/` and
`scripts/`. `firmware/extracted/` remains empty (checked before and after).

**Date of work:** 2026-11-11. **Parser:** `scripts/firmware-format/fat_parse.py` (new;
`fpupdate_inspect.py` was not modified or imported).

---

## 0. Verdict summary

| Item | Verdict | Basis (detail in §8) |
|---|---|---|
| **H3** — flat-image reading; BPB-derived FAT/root parse | **PASS** | All four files: BPB-only geometry derivation, 0 bounds/chain FAILs, root dirs parse, 2,294–2,457 file chains (full tree) exactly cover their recorded sizes |
| **A: → volume A / B: → volume B mapping** | **SETTLED** | `A:\RO_RES` names land in volume A's root; `B:\USER_RES` names land in volume B's root; the reverse assignment is impossible with these names |
| `RO_RES` present in volume A root | **PASS (observed)** | exactly one live root entry, attr `0x10`, name `RO_RES`, cluster 2 |
| `USER_RES` present in volume B root | **PASS (observed)** | exactly one live root entry, attr `0x10`, name `USER_RES`, cluster 2 |
| FAT1 ↔ FAT2 mirrored-copy convention | **DEVIATION** (characterised, non-fatal) | FAT2 is a pristine format template (only entries 0/1 set) in **all four files**; FAT1 carries the live allocation. See §4.3 |
| Geometry tiling (data area an exact multiple of cluster size) | **DEVIATION** (information only) | volume A leaves 3 sectors, volume B leaves 1 sector unaddressable as whole clusters (§3) |
| HDR3 name list = on-disk file index | **NOT SUPPORTED** (separate prediction, not part of H3) | 2 of 19 names absent in 1.01/1.20 (`UIBTGPS.BIN`, `UIBTRES.BIN`), and `IQ\BOOTLSC.BIN` absent in 2.00 (§7) |

**Bottom line:** starting from the two BPBs alone, both volumes parse as ordinary
FAT16 with self-consistent FAT1 chains and a clean root directory. H3 is confirmed at
the filesystem level; the A:/B: mapping that T-001 left PROVISIONAL is now settled for
all four images. This says nothing about file *contents*, executable identity, or
architecture.

---

## 1. Inputs (re-verified here, not trusted from the task brief)

SHA-256 and size were recomputed at the start and again at the end of the work; both
passes matched. Originals were never opened for writing (`open(path, "rb")` only).

| File | Bytes (dec) | Bytes (hex) | SHA-256 | Matches brief |
|---|---|---|---|---|
| `firmware/original/1.01/FPUPDATE.DAT` | 162,254,474 | `0x9ABCE8A` | `a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d` | YES |
| `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 | `0x9C2478A` | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` | YES |
| `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 | `0x9C0CE6A` | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` | YES |
| `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `0x9E1D66A` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | YES |

Re-verification command: `shasum -a 256 firmware/original/*/FPUPDATE.DAT` plus
`stat -f '%z %N'`. mtimes before and after the work: `2026-11-11T09:30:15`, unchanged.

Tool: **CPython 3.14.6** (`/usr/local/bin/python3`), stdlib only
(`hashlib`, `struct`, `os`, `argparse`). No third-party parser or filesystem driver was
used, so no OS FAT driver was allowed to "repair" or cache anything.

---

## 2. Method and reproducibility

The parser derives everything from the 512-byte BPB at a caller-supplied absolute
offset. No offset, size, cluster count, or FAT value is hardcoded:

```
python3 scripts/firmware-format/fat_parse.py firmware/original/1.01/FPUPDATE.DAT --label 1.01 --depth 2
python3 scripts/firmware-format/fat_parse.py firmware/original/1.20/FPUPDATE.DAT --label 1.20 --depth 2
python3 scripts/firmware-format/fat_parse.py firmware/original/1.30/FPUPDATE.DAT --label 1.30 --depth 2
python3 scripts/firmware-format/fat_parse.py firmware/original/2.00/FPUPDATE.DAT --label 2.00 --depth 2
```

For complete-tree chain closure (every nested directory, not just one level) the same
parser was also run with `--depth 6`, which reaches every directory in both volumes
(deepest observed path is 6 levels; `--depth 12` produced identical directory and file
counts, so the trees are fully covered). The depth-2 runs are the ones whose listings
appear in §6; the full-tree closure numbers are in §4.4.

Default `--volumes 0xA3D20,0x78A3D20`. Output for 1.01 is 642 lines; each run exits 0
(no FAIL). Determinism: two consecutive 1.01 runs produced byte-identical output,
SHA-256 `1dae7f07f62eeecf7cc8130536d3ad2f5df3a5b3f3b9d396770784132b7b31c3`.

Bounds model: every computed range is checked against the image size **and** the
volume end; a failure prints the attempted `[start,end)` and is counted as FAIL. The
parser never clamps an offset. It prints only metadata (BPB fields, FAT statistics,
directory-entry header fields) and digests, never file content.

---

## 3. Derived geometry (computed from the BPB bytes only)

Both BPBs are **byte-identical across all four firmware versions**:

| Volume | BPB at | BPB sector SHA-256 (all 4 files) |
|---|---|---|
| A | `0xA3D20` (671008) | `fc0917e3dd2a0010615ca104768141f35d364a35390025eb027485ba80dc07d9` |
| B | `0x78A3D20` (126500128) | `e94d2277b0d6fb66dac538e1aa7a77e24184f5cae243b08ad4f097624a2083e2` |

### 3.1 Volume A — `[0xA3D20, 0x78A3D20)`

BPB fields (little-endian): jump `e9 00 00`; OEM `"ICATCH  "`; bytes/sector **512**;
sectors/cluster **4**; reserved **1**; FATs **2**; root entries **512**; total
sectors 16 = 0; media `0xF8`; sectors/FAT **240**; total sectors 32 = **245760**;
FS type `"FAT16   "`; `55 AA` at `+0x1FE` (absolute `0xA3F1E`).

```
volume length   = 245760 x 512                  = 0x07800000 (125,829,120 B)
cluster size    = 4 x 512                       = 2048 B
FAT start       = 0xA3D20 + 1 x 512             = 0xA3F20   (671,520)
FAT bytes       = 240 x 512                     = 0x1E000   (122,880 B)
FAT1            = [0xA3F20, 0xC1F20)            = [671,520, 794,400)
FAT2            = [0xC1F20, 0xDFF20)            = [794,400, 917,280)
root start      = 0xA3F20 + 2 x 240 x 512       = 0xDFF20   (917,280)
root bytes      = 512 x 32 = 16384 = 32 sectors (no padding)
root dir        = [0xDFF20, 0xE3F20)            = [917,280, 933,664)
data start      = 0xE3F20                       (933,664)
data sectors    = 245760 - 1 - 2x240 - 32       = 245,247
clusters        = 245247 // 4                   = 61,311  (remainder 3 sectors)
valid clusters  = 2 .. 61,312
volume end      = 0xA3D20 + 245760x512          = 0x78A3D20 (126,500,128)
cluster c -> abs = 0xE3F20 + (c - 2) x 2048
FAT entry c      = 0xA3F20 + 2 x c
```

FAT type by cluster count: 61,311 is inside the FAT16 range 4,085–65,524 → **FAT16**.
FAT capacity: 61,440 entries ≥ 61,313 needed (61,311 clusters + 2 reserved), 127 slack.

*Remainder note:* 245,247 data sectors is not divisible by 4, so 3 sectors
(1,536 B) after the last full cluster are not addressable as a cluster. The volume
still tiles exactly to `0x78A3D20`. This is a packing-tool rounding artifact, not a
parse failure; no offset was adjusted.

### 3.2 Volume B — `[0x78A3D20, 0x82A3D20)`

BPB fields: same jump/OEM/media/FS type; bytes/sector **512**; sectors/cluster **2**;
reserved **1**; FATs **2**; root entries **512**; total sectors 16 = **20480**;
total sectors 32 = 0; sectors/FAT **40**; `55 AA` at `0x78A51E`.

```
volume length   = 20480 x 512                   = 0x00A00000 (10,485,760 B)
cluster size    = 2 x 512                       = 1024 B
FAT start       = 0x78A3D20 + 512               = 0x78A3F20 (126,500,640)
FAT bytes       = 40 x 512                      = 0x5000    (20,480 B)
FAT1            = [0x78A3F20, 0x78A8F20)        = [126,500,640, 126,521,120)
FAT2            = [0x78A8F20, 0x78ADF20)        = [126,521,120, 126,541,600)
root start      = 0x78A3F20 + 2 x 40 x 512      = 0x78ADF20 (126,541,600)
root bytes      = 512 x 32 = 16,384 = 32 sectors
root dir        = [0x78ADF20, 0x78B1F20)        = [126,541,600, 126,557,984)
data start      = 0x78B1F20                      (126,557,984)
data sectors    = 20480 - 1 - 2x40 - 32         = 20,367
clusters        = 20367 // 2                    = 10,183  (remainder 1 sector)
valid clusters  = 2 .. 10,184
volume end      = 0x78A3D20 + 20480x512         = 0x82A3D20 (136,985,888)
cluster c -> abs = 0x78B1F20 + (c - 2) x 1024
```

FAT type: 10,183 clusters → **FAT16**. Capacity 10,240 ≥ 10,185 needed, 55 slack.
Remainder: 1 sector (512 B). Volume end `0x82A3D20` matches the `firstburn` block
offset already recorded in `container-map.md` §5.6.

Both volumes end well inside the image (image sizes 162–166 MB; volume B ends at
136,985,888 B), so the trailer/later blocks are outside both filesystems.

---

## 4. FAT audit

### 4.1 Boot entries

| Volume | FAT[0] | FAT[1] | Media | Verdict |
|---|---|---|---|---|
| A (all 4) | `0xFFF8` | `0xFFFF` | `0xF8` | PASS — low byte of FAT[0] = media, high byte `0xFF` |
| B (all 4) | `0xFFF8` | `0xFFFF` | `0xF8` | PASS — same check |

### 4.2 Cluster accounting (FAT1, clusters 2..max)

| Version | Vol | free | used | EOC | bad | reserved | sum |
|---|---|---|---|---|---|---|---|
| 1.01 | A | 9,360 | 49,579 | 2,372 | 0 | 0 | 61,311 |
| 1.20 | A | 9,378 | 49,561 | 2,372 | 0 | 0 | 61,311 |
| 1.30 | A | 9,371 | 49,562 | 2,378 | 0 | 0 | 61,311 |
| 2.00 | A | 4,123 | 54,649 | 2,539 | 0 | 0 | 61,311 |
| 1.01 | B | 10,178 | 2 | 3 | 0 | 0 | 10,183 |
| 1.20 | B | 10,178 | 2 | 3 | 0 | 0 | 10,183 |
| 1.30 | B | 10,176 | 2 | 5 | 0 | 0 | 10,183 |
| 2.00 | B | 10,176 | 2 | 5 | 0 | 0 | 10,183 |

No bad-cluster marks in any volume/version. No reserved-value chains. Every table sums
to exactly the cluster count derived from the BPB — an independent cross-check that the
FAT size and total-sector fields agree with the table contents.

### 4.3 FAT1 vs FAT2 — DEVIATION (this is the only non-PASS result)

The two FAT copies are **not** byte-identical in any of the four files. Diagnosis: FAT2
is a pristine formatted table — only entries 0 and 1 are set (`0xFFF8`, `0xFFFF`); every
other entry is `0x0000`. FAT2's SHA-256 is **identical in all four versions**, while
FAT1's differs per version:

| Volume | FAT2 SHA-256 (all 4 versions) | FAT1 SHA-256 by version |
|---|---|---|
| A | `031cac000f3f2e56b5d195df9297bb4113b1d823788d09a6ea59226d5c53f2b9` | 1.01 `034d3828…bcc1c`; 1.20 `d2444d59…ecdbd`; 1.30 `e6dbdc9f…3c91`; 2.00 `d03de2b1…1268` |
| B | `a48e8b45307fa032ba2faa469017807ece68e19e9bed3102a758e5549a6fa046` | 1.01/1.20 `2ac91eb5…ea0d`; 1.30/2.00 `acf7c145…2abc` |

First differing byte, exact:

| Version | Vol | First diff (FAT-relative) | Absolute offset | FAT1 byte | FAT2 byte | Differing bytes / ranges |
|---|---|---|---|---|---|---|
| 1.01 | A | entry 2 low byte, `0x4` | `0xA3F24` (671,524) | `0x03` | `0x00` | 103,571 of 122,880 B, 331 ranges |
| 1.01 | B | entry 2 low byte, `0x4` | `0x78A3F24` (126,500,644) | `0xF8` | `0x00` | 8 of 20,480 B, 3 ranges |
| 1.20 | A | entry 2 low byte, `0x4` | `0xA3F24` (671,524) | `0x03` | `0x00` | 103,535 of 122,880 B, 331 ranges |
| 1.20 | B | entry 2 low byte, `0x4` | `0x78A3F24` (126,500,644) | `0xF8` | `0x00` | 8 of 20,480 B, 3 ranges |
| 1.30 | A | entry 2 low byte, `0x4` | `0xA3F24` (671,524) | `0x03` | `0x00` | 103,550 of 122,880 B, 330 ranges |
| 1.30 | B | entry 2 low byte, `0x4` | `0x78A3F24` (126,500,644) | `0xF8` | `0x00` | 12 of 20,480 B, 3 ranges |
| 2.00 | A | entry 2 low byte, `0x4` | `0xA3F24` (671,524) | `0x03` | `0x00` | 114,031 of 122,880 B, 345 ranges |
| 2.00 | B | entry 2 low byte, `0x4` | `0x78A3F24` (126,500,644) | `0xF8` | `0x00` | 12 of 20,480 B, 3 ranges |

Interpretation, and why FAT1 is the authoritative copy: FAT1's allocation is exactly
consistent with the directory tree — **in the full-tree walk, 2,294 of 2,294 file
entries in 1.01 and 2,457 of 2,457 in 2.00 have a chain length exactly equal to
`ceil(size / cluster_size)` (zero slack)**, every
directory chain ends in EOC, and every `..` entry points at its real parent. FAT2 by
contrast marks every cluster free, which would contradict the root entry that references
cluster 2. A coherent allocation of 2,294 file entries cannot arise by accident, so the writer
populated FAT1 only and never mirrored it into FAT2.

Grade: **CONFIRMED observation** (hashes, offsets, and the exact byte counts above).
**UNKNOWN:** whether the camera's FAT driver would object to the stale mirror — that is
a runtime question, not answerable statically. It does **not** falsify H3: H3's
falsifier is an inconsistent *chain*, and the live chain (FAT1) is fully consistent.

### 4.4 Chain closure

Per-file checks at `--depth 6` (parser follows each file's chain and compares its
length with `ceil(size / cluster_size)`). Directories walked: 81 in 1.01/1.20, 81 in
1.30, 87 in 2.00; no directory cluster is reachable by two paths within a volume.

| Version | file entries checked | chain length == clusters needed | short | max slack |
|---|---|---|---|---|
| 1.01 | 2,294 | 2,294 | 0 | 0 |
| 1.20 | 2,294 | 2,294 | 0 | 0 |
| 1.30 | 2,302 | 2,302 | 0 | 0 |
| 2.00 | 2,457 | 2,457 | 0 | 0 |

At the shallower `--depth 2` setting used for the §6 listings the corresponding counts
are 182 / 182 / 184 / 179, also all exact. No loops, no free/nonexistent next-cluster,
no out-of-range cluster, in any of the four images (parser reports each as a FAIL; zero
occurred).

---

## 5. Root directories (all four files)

Root-directory region hashes are **identical across all four versions**:

| Volume | Root dir range | SHA-256 (all 4 files) |
|---|---|---|
| A | `[0xDFF20, 0xE3F20)` = `[917,280, 933,664)` | `d986cfd2810aec53a00abe256e4da91dc8cd08e4fb6f6091a0eb489dfec74cb5` |
| B | `[0x78ADF20, 0x78B1F20)` = `[126,541,600, 126,557,984)` | `16d7c624d85333a2160ceb836551dd3bfbe0c247b669ae25dac9a790201a3453` |

Each root is minimal: exactly **one live entry**, terminator at entry 1, and the
remaining 511 entries are zero (13 non-zero bytes total in the 16,384-byte region — 11
name bytes + attribute + one cluster byte). No deleted (`0xE5`) entries, no volume-label
entry, nothing after the terminator. This is the same in 1.01, 1.20, 1.30 and 2.00.

| Version | Volume | Root entry | Raw 8.3 | Attr | Size | First cluster | Absolute offset of cluster 2 |
|---|---|---|---|---|---|---|---|
| all 4 | A | 0 | `RO_RES` | `0x10` DIR | 0 | 2 | `0xE3F20` (933,664) |
| all 4 | B | 0 | `USER_RES` | `0x10` DIR | 0 | 2 | `0x78B1F20` (126,557,984) |

Both starting clusters are inside the valid range (2..61,312 for A, 2..10,184 for B) —
the required in-range check **PASS** for every root entry in every file.

`RO_RES`'s first cluster begins exactly at volume A's data-area start, i.e. immediately
after the root directory; `USER_RES`'s begins at volume B's data-area start. `.`/`..`
entries are consistent (`RO_RES`: `.`→2, `..`→0-root convention; `USER_RES`: same).

---

## 6. One level below the roots (metadata only)

### 6.1 `A:\RO_RES` — 62 children, identical names in all four versions

Chain: 2 clusters `[2, 3]` (2 → 3 → EOC), 64 live entries including `.` and `..`.
Absolute offset formula for both 1.01 and 2.00 (same geometry):
`0xE3F20 + (cluster - 2) x 2048`. `clus 2.00` is shown to expose the layout shift.

| name (LFN if present) | 8.3 | attr | size | clus 1.01 | clus 2.00 | abs off 1.01 |
|---|---|---|---|---|---|---|
| ALCLimit000.TXT | ALCLim~1.TXT | 0x00 plain | 22 | 192 | 206 | 0x142F20 |
| ALCLimitN01.TXT | ALCLim~2.TXT | 0x00 plain | 22 | 193 | 207 | 0x143720 |
| ALCLimitN02.TXT | ALCLim~3.TXT | 0x00 plain | 22 | 194 | 208 | 0x143F20 |
| ALCLimitN03.TXT | ALCLim~4.TXT | 0x00 plain | 22 | 195 | 209 | 0x144720 |
| ALCLimitN04.TXT | ALCLim~5.TXT | 0x00 plain | 22 | 196 | 210 | 0x144F20 |
| ALCLimitN05.TXT | ALCLim~6.TXT | 0x00 plain | 22 | 197 | 211 | 0x145720 |
| ALCLimitN06.TXT | ALCLim~7.TXT | 0x00 plain | 22 | 198 | 212 | 0x145F20 |
| ALCLimitN07.TXT | ALCLim~8.TXT | 0x00 plain | 22 | 199 | 213 | 0x146720 |
| ALCLimitN08.TXT | ALCLim~9.TXT | 0x00 plain | 22 | 200 | 214 | 0x146F20 |
| ALCLimitN09.TXT | ALCLi~10.TXT | 0x00 plain | 22 | 201 | 215 | 0x147720 |
| ALCLimitN10.TXT | ALCLi~11.TXT | 0x00 plain | 22 | 202 | 216 | 0x147F20 |
| ALCLimitN11.TXT | ALCLi~12.TXT | 0x00 plain | 22 | 203 | 217 | 0x148720 |
| ALCLimitN12.TXT | ALCLi~13.TXT | 0x00 plain | 22 | 204 | 218 | 0x148F20 |
| ALCLimitP01.TXT | ALCLi~14.TXT | 0x00 plain | 22 | 205 | 219 | 0x149720 |
| ALCLimitP02.TXT | ALCLi~15.TXT | 0x00 plain | 22 | 206 | 220 | 0x149F20 |
| ALCLimitP03.TXT | ALCLi~16.TXT | 0x00 plain | 22 | 207 | 221 | 0x14A720 |
| ALCLimitP04.TXT | ALCLi~17.TXT | 0x00 plain | 22 | 208 | 222 | 0x14AF20 |
| ALCLimitP05.TXT | ALCLi~18.TXT | 0x00 plain | 22 | 209 | 223 | 0x14B720 |
| ALCLimitP06.TXT | ALCLi~19.TXT | 0x00 plain | 22 | 210 | 224 | 0x14BF20 |
| ALCLimitP07.TXT | ALCLi~20.TXT | 0x00 plain | 22 | 211 | 225 | 0x14C720 |
| ALCLimitP08.TXT | ALCLi~21.TXT | 0x00 plain | 22 | 212 | 226 | 0x14CF20 |
| ALCLimitP09.TXT | ALCLi~22.TXT | 0x00 plain | 22 | 213 | 227 | 0x14D720 |
| ALCLimitP10.TXT | ALCLi~23.TXT | 0x00 plain | 22 | 214 | 228 | 0x14DF20 |
| ALCLimitP11.TXT | ALCLi~24.TXT | 0x00 plain | 22 | 215 | 229 | 0x14E720 |
| ALCLimitP12.TXT | ALCLi~25.TXT | 0x00 plain | 22 | 216 | 230 | 0x14EF20 |
| ALCSTR.TXT | ALCSTR.TXT | 0x00 plain | 24 | 217 | 231 | 0x14F720 |
| ALCZoom.TXT | ALCZoo~1.TXT | 0x00 plain | 407 | 218 | 232 | 0x14FF20 |
| BADPIX.BIN | BADPIX.BIN | 0x00 plain | 4 | 219 | 233 | 0x150720 |
| BK_UI.BIN | BK_UI.BIN | 0x00 plain | 2432 | 220 | 234 | 0x150F20 |
| BPCAP.BIN | BPCAP.BIN | 0x00 plain | 12 | 222 | 236 | 0x151F20 |
| BPVIDEO0.BIN | BPVIDEO0.BIN | 0x00 plain | 12 | 223 | 237 | 0x152720 |
| BPVIDEO1.BIN | BPVIDEO1.BIN | 0x00 plain | 12 | 224 | 238 | 0x152F20 |
| BPVIDEO2.BIN | BPVIDEO2.BIN | 0x00 plain | 12 | 225 | 239 | 0x153720 |
| BPVIDEO3.BIN | BPVIDEO3.BIN | 0x00 plain | 12 | 226 | 240 | 0x153F20 |
| BPVIDEO4.BIN | BPVIDEO4.BIN | 0x00 plain | 12 | 227 | 241 | 0x154720 |
| COLD.BIN | COLD.BIN | 0x00 plain | 1216 | 228 | 242 | 0x154F20 |
| DEFTPXL0.BIN | DEFTPXL0.BIN | 0x00 plain | 3800 | 229 | 243 | 0x155720 |
| DEFTPXL1.BIN | DEFTPXL1.BIN | 0x00 plain | 153600 | 231 | 245 | 0x156720 |
| FONTENG.SFN | FONTENG.SFN | 0x00 plain | 115416 | 306 | 320 | 0x17BF20 |
| GaussianFilter3x3_dsp1.bin | Gaussi~1.bin | 0x00 plain | 1048576 | 363 | 377 | 0x198720 |
| TOUCH.BIN | TOUCH.BIN | 0x00 plain | 25814 | 875 | 889 | 0x298720 |
| USBHIDE.TXT | USBHIDE.TXT | 0x00 plain | 528 | 888 | 902 | 0x29EF20 |
| USBSTR.TXT | USBSTR.TXT | 0x00 plain | 514 | 889 | 903 | 0x29F720 |
| USBUVC.BIN | USBUVC.BIN | 0x00 plain | 801 | 890 | 904 | 0x29FF20 |
| VIDEOPIX0.BIN | VIDEOP~1.BIN | 0x00 plain | 16950 | 891 | 905 | 0x2A0720 |
| VIDEOPIX1.BIN | VIDEOP~2.BIN | 0x00 plain | 16950 | 900 | 914 | 0x2A4F20 |
| VIDEOPIX2.BIN | VIDEOP~3.BIN | 0x00 plain | 16950 | 909 | 923 | 0x2A9720 |
| VIDEOPIX3.BIN | VIDEOP~4.BIN | 0x00 plain | 16950 | 918 | 932 | 0x2ADF20 |
| VIDEOPIX4.BIN | VIDEOP~5.BIN | 0x00 plain | 16950 | 927 | 941 | 0x2B2720 |
| CV_PATTERNS | CV_PAT~1 | 0x10 DIR | — | 4 | 4 | cluster 4 @ `0xE4F20` |
| CV_PATTERNS_PV | CV_PAT~2 | 0x10 DIR | — | 6 | 6 | cluster 6 @ `0xE5F20` |
| CV_PATTERNS_VIDEO | CV_PAT~3 | 0x10 DIR | — | 29 | 29 | cluster 29 @ `0xF1720` |
| DISP | DISP | 0x10 DIR | — | 31 | 31 | cluster 31 @ `0xF2720` |
| FONT | FONT | 0x10 DIR | — | 32 | 32 | cluster 32 @ `0xF2F20` |
| FTRACK | FTRACK | 0x10 DIR | — | 33 | 33 | cluster 33 @ `0xF3720` |
| ICON | ICON | 0x10 DIR | — | 34 | 34 | cluster 34 @ `0xF3F20` |
| IQ | IQ | 0x10 DIR | — | 37 | 37 | cluster 37 @ `0xF5720` |
| JPG | JPG | 0x10 DIR | — | 38 | 38 | cluster 38 @ `0xF5F20` |
| PNG | PNG | 0x10 DIR | — | 41 | 41 | cluster 41 @ `0xF7720` |
| STARBURST | STARBU~1 | 0x10 DIR | — | 187 | 201 | cluster 187 @ `0x140720` |
| TXT | TXT | 0x10 DIR | — | 188 | 202 | cluster 188 @ `0x140F20` |
| WAV | WAV | 0x10 DIR | — | 191 | 205 | cluster 191 @ `0x142720` |

All directory offsets were computed with the same formula as the files and
cross-checked against the parser's `DIR … first-cluster` values and its chain listings;
the `.` and `..` entries of those directories also resolve to the expected clusters.
Nothing here rests on a single offset coincidence: all 62 entries resolve to an
in-range cluster whose chain closes.

LFN integrity: the 1.01 depth-2 listing contains 162 LFN-carrying entries; the full-tree
walk contains 2,278 (1.01), 2,278 (1.20), 2,284 (1.30) and 2,444 (2.00). Every one
reassembled with a matching FAT LFN checksum and the expected descending sequence:
zero checksum mismatches and zero sequence errors were reported in any version. LFN
names in this directory (`ALCLimit000.TXT`, `GaussianFilter3x3_dsp1.bin`,
`CV_PATTERNS`, …) are therefore read from the image, not inferred from the 8.3 aliases.

### 6.2 `B:\USER_RES` — identical in 1.01/1.20; 1.30/2.00 add two names

Chain: 1 cluster `[2]`. Cluster 2 → `0x78B1F20`, cluster 3 → `0x78B2320`, cluster 4 →
`0x78B2720`, cluster 5 → `0x78B2B20`, cluster 6 → `0x78B2F20` (cluster size 1024).

| Version | Entry | Name | Attr | Size | Cluster | Absolute offset | Chain |
|---|---|---|---|---|---|---|---|
| 1.01/1.20 | [2] | `UIDATA.BIN` | 0x00 | 2432 | 4 | `0x78B2720` (126,560,032) | 3 clusters `[4,5,6]`, need 3 → OK |
| 1.01/1.20 | [3] | `RES_JPG` | 0x10 DIR | — | 3 | `0x78B2320` (126,559,008) | 1 cluster, empty (`.`/`..` only) |
| 1.30/2.00 | [2] | `LOG_DSC0.BIN` | 0x00 | 84 | 4 | `0x78B2720` (126,560,032) | 1 cluster → OK |
| 1.30/2.00 | [3] | `LOG_FMT0.BIN` | 0x00 | 36 | 5 | `0x78B2B20` (126,561,056) | 1 cluster → OK |
| 1.30/2.00 | [4] | `UIDATA.BIN` | 0x00 | 2432 | 6 | `0x78B2F20` (126,562,080) | 3 clusters `[6,7,8]`, need 3 → OK |
| 1.30/2.00 | [5] | `RES_JPG` | 0x10 DIR | — | 3 | `0x78B2320` (126,559,008) | 1 cluster, empty |

`RES_JPG` contains only `.` (→3) and `..` (→2) in every version — an empty placeholder
directory. Volume B's remaining clusters are `0xFF` erase fill (99.39 % of the volume
bytes are `0xFF`), consistent with a mostly empty 10 MiB user volume.

### 6.3 Directory inventory below `A:\RO_RES`

| Directory | 1.01 first cluster | 1.01 chain | 1.01 live entries | 2.00 first cluster | 2.00 live entries |
|---|---|---|---|---|---|
| RO_RES | 2 | 2 clusters `[2,3]` | 64 | 2 | 64 |
| CV_PAT~1 (`CV_PATTERNS`) | 4 | 1 | 3 | 4 | 3 |
| CV_PAT~2 (`CV_PATTERNS_PV`) | 6 | 1 | 10 | 6 | 10 |
| CV_PAT~3 (`CV_PATTERNS_VIDEO`) | 29 | 1 | 5 | 29 | 5 |
| DISP | 31 | 1 | 7 | 31 | **5** (2 removed) |
| FONT | 32 | 1 | 11 | 32 | 11 |
| FTRACK | 33 | 1 | 3 | 33 | 3 |
| ICON | 34 | 1 | 4 | 34 | 4 |
| IQ | 37 | 1 | 7 | 37 | **4** (3 removed) |
| JPG | 38 | 2 | 31 | 38 | 31 |
| PNG | 41 | 1 | 10 | 41 | **11** (+1 dir `FIC`) |
| STARBURST (`STARBU~1`) | 187 | 1 | 3 | 201 | 3 |
| TXT | 188 | 3 | 72 | 202 | 72 |
| WAV | 191 | 1 | 7 | 205 | 7 |

Every `DISP`/`IQ`/`PNG` chain is 1 cluster and ends in EOC; `JPG` is `[38,39]` and
`TXT` is 3 clusters. Entry counts include `.` and `..`.

Structural delta 1.01 → 2.00 (metadata only, recorded for T-004's benefit): all 62
direct children of `RO_RES` keep their names and sizes; the 10 directories whose first
clusters are 4–41 keep their cluster numbers, while the other 52 entries shift by
exactly **+14 clusters** (28,672 B) — a net insertion of 14 clusters below cluster 187.
`IQ` lost `BOOTIQ.BIN`, `BOOTLIQ.BIN`, `BOOTLSC.BIN`; `DISP` lost `DISPGAMA.BIN` (48 B)
and `DISPMAX.BIN`; `PNG` gained a `FIC` subtree — 6 directories at clusters 44–49, each
empty apart from `.`/`..` — which accounts for the entire 6-directory increase seen in
the full-tree walk (81 → 87). How the remaining part of the net +14 shift is composed
was not analysed; it is a layout fact for T-004, not needed for T-007's verdict.

---

## 7. HDR3 name list vs on-disk entries

The HDR3 records were already known to be `A:\…`/`B:\…` paths (CONFIRMED, item 3).
Checking each listed name against the parsed trees:

| HDR3 record (1.01/1.20 list) | 1.01 | 1.20 | 1.30 | 2.00 |
|---|---|---|---|---|
| `A:\RO_RES\COLD.BIN` | present | present | present | present |
| `A:\RO_RES\DEFTPXL0.BIN` | present | present | present | present |
| `A:\RO_RES\DEFTPXL1.BIN` | present | present | present | present |
| `A:\RO_RES\BPCAP.BIN` | present | present | present | present |
| `A:\RO_RES\BPVIDEO0..4.BIN` (5) | present | present | present | present |
| `A:\RO_RES\VIDEOPIX0..4.BIN` (5) | present (LFN) | present | present | present |
| `A:\RO_RES\IQ\LSCIQ.BIN` | present | present | present | present |
| `A:\RO_RES\IQ\BOOTLSC.BIN` | present | present | present | **ABSENT** |
| `B:\USER_RES\UIBTGPS.BIN` | **ABSENT** | **ABSENT** | **ABSENT** | **ABSENT** |
| `B:\USER_RES\UIBTRES.BIN` | **ABSENT** | **ABSENT** | **ABSENT** | **ABSENT** |
| `B:\USER_RES\UIDATA.BIN` | present | present | present | present |
| `B:\USER_RES\LOG_DSC0.BIN` (added at 1.30) | — | — | present | present |
| `B:\USER_RES\LOG_FMT0.BIN` (added at 1.30) | — | — | present | present |

Totals: 17/19 present in 1.01 and 1.20; 19/21 in 1.30; 18/21 in 2.00.

The `LOG_DSC0.BIN` / `LOG_FMT0.BIN` correspondence is a positive control: these two
names appear in the directory **exactly** in the two versions whose HDR3 list adds them,
and volume B's FAT1 hash splits on the same boundary (1.01 = 1.20, 1.30 = 2.00). Two
independent structures changed together.

The absence of `UIBTGPS.BIN` and `UIBTRES.BIN` was checked two ways: (a) full depth-2
tree parse of every directory in volume B; (b) byte search of the whole 10 MiB volume B
for both names in ASCII **and** UTF-16LE (to cover LFN storage) — 0 hits in all four
versions. They are genuinely not present, not merely renamed by an 8.3 alias.

**Interpretation (PROVISIONAL):** HDR3 behaves like a *load/request list* the updater
uses, not a complete manifest of volume contents. A name can be absent (2 of 19) and a
file can be present without being listed. Why an updater asks for two missing files is
**UNKNOWN** — candidates include optional-at-runtime resources, a list that predates a
layout change, or a different volume being authoritative at runtime. Not tested here.

---

## 8. Hypothesis and mapping verdicts

### H3 — PASS

H3's stated falsifiable test (`findings/hypotheses.md` H3): parse volume A's FAT/root
from the BPB at `0xA3D20` only; a valid root containing `RO_RES` (and `USER_RES` in
volume B) confirms; an inconsistent FAT chain falsifies.

Evidence for PASS, all from the BPB bytes alone:

1. Both BPBs are self-consistent FAT16 (every field checked, §3), and the derived
   volumes tile exactly onto `[0xA3D20, 0x78A3D20)` and `[0x78A3D20, 0x82A3D20)` with
   no adjustment and no gap.
2. Root directories parse with a single live directory entry each, terminator and
   all-zero tail in the expected place; `RO_RES` (volume A) and `USER_RES` (volume B)
   are exactly those entries, with the correct directory attribute and in-range cluster.
3. FAT1 chains close for every file in the full tree: 2,294/2,294 (1.01), 2,294/2,294
   (1.20), 2,302/2,302 (1.30), 2,457/2,457 (2.00), with chain length exactly equal to
   the clusters needed for the recorded size and zero slack.
4. Every directory chain ends in EOC; no loops, no free-cluster links, no out-of-range
   clusters, no bad-cluster marks (0 in all eight volume instances).
5. The same method, unchanged, parses all four files — including 2.00, whose volume A
   is far fuller (54,649 used clusters vs 49,579) — so the result is not an artefact of
   one image.

The FAT1/FAT2 mirror deviation (§4.3) does not falsify H3: the falsifier is an
inconsistent chain, and the live FAT1 allocation is exactly consistent with the tree.
It is recorded as a real deviation from the two-identical-copies convention so that no
later step assumes a valid FAT2.

### A: → volume A, B: → volume B — SETTLED

- Volume A's root contains `RO_RES` and nothing else; volume B's root contains
  `USER_RES` and nothing else. The opposite names occur 0 times in the other volume's
  120 MiB / 10 MiB region in all four files (ASCII byte count, parser cross-check).
- HDR3 uses exactly two roots: `A:\RO_RES\…` and `B:\USER_RES\…` (1.01/1.20: 16 A:
  names + 3 B: names; 1.30/2.00 add two B: names).
- The alternative assignment is excluded: `B:\USER_RES\…` cannot refer to volume A
  because volume A's root has no `USER_RES` entry, and `A:\RO_RES\…` cannot refer to
  volume B for the same reason.
- Size plausibility now corroborates rather than carries the claim: the 120 MiB volume
  holds the resource tree (49,579 used clusters ≈ 96.8 MiB) and the 10 MiB volume holds
  `UIDATA.BIN` plus an empty `RES_JPG`.

Scope of the claim: this establishes the *name-level* mapping. It does not establish
how the camera's firmware mounts the volumes (drive letters could be assigned
differently at runtime), only that the HDR3 paths correspond one-to-one to these two
FAT roots.

### HDR3-as-file-index — NOT SUPPORTED (separate from H3)

2/19 names absent in 1.01/1.20, 3/21 in 2.00. This is reported as an observation, not
as an H3 result; H3 did not predict it.

---

## 9. Detection vs. verification; what this does NOT prove

- **Detected (observation):** the BPB fields, the FAT values, the directory entries, and
  the computed offsets. These are bytes read from the image and printed.
- **Verified (cross-checks that could have failed):** geometry arithmetic against total
  sectors; FAT capacity against cluster count; FAT entry counts summing to the derived
  cluster count; every file's chain length against its recorded size; `..` entries
  against real parent clusters; LFN checksums; identical results with an unchanged
  method on four images.
- **Not proved, and not attempted:**
  - Any file **content**, checksum of content, or that a file's bytes are meaningful.
  - Executable identity, instruction set, endianness, or entry points.
  - That the camera would mount these volumes or accept this image (no execution, no
    flashing, no device access).
  - The meaning of the 0x500 trailer or any signature.
  - Whether a stale FAT2 is tolerated by the camera's FAT driver.
  - That `RO_RES`/`USER_RES` are the only volumes the firmware ever reads.

---

## 10. Negative controls (parser failure paths)

The parser was run against deliberately wrong BPB offsets to confirm it fails loudly
rather than producing plausible output:

| Control | Command | Result |
|---|---|---|
| BPB shifted by 1 byte | `--volumes 0xA3D21` | 6 FAILs: jump `'000049'` not `0xE9/0xEB`; bytes/sector 1026; FATs 0; geometry not derived. exit 1 |
| FAT1 start used as a BPB | `--volumes 0xA3F20` | 7 FAILs: jump `'f8ffff'`; bytes/sector 63743; sectors/cluster 255; geometry not derived. exit 1 |
| BPB beyond EOF | `--volumes 0x9ABCE00` | 1 FAIL: `[0x9ABCE00,0x9ABD000)` exceeds image size `0x9ABCE8A` (162,254,474). exit 1, no traceback |
| Unreadable path | `/nonexistent` | usage/I/O error, exit 2 |

These show the bounds checks are live: the parser does not clamp, guess, or continue
past a bad BPB.

---

## 11. Reproduction and integrity

Full commands are in §2 and §10. Parser usage is in the file header.

- Originals re-hashed after all work: identical to §1; mtimes unchanged.
- `firmware/extracted/` checked before and after: **empty**.
- No file was written outside `research/firmware-format/fat-parse.md` and
  `scripts/firmware-format/fat_parse.py`.
- Output is deterministic (identical SHA-256 over two runs).
- Per-version output sizes at `--depth 2`: 1.01 642 lines, 1.20 642, 1.30 646, 2.00
  637. At `--depth 6`: 5,306 / 5,306 / 5,322 / 5,674 lines. FAIL count 0 in all runs;
  DEVIATION count 2 per file (FAT mirror, volumes A and B).

---

## 12. What this makes proposable next (all still require approval)

1. **Component extraction proposal (separate owner approval).** Now that every
   component has an exact `[start,end)` range, size, and chain, a future task could
   propose writing specific files to `firmware/extracted/<label>/…` with a manifest
   (source SHA-256, FAT chain, byte range, output hash). This task does **not** do that
   and `firmware/extracted/` is untouched.
2. **T-005 gating.** H9's "executable bytes" question still needs an extracted,
   identified component; nothing here identifies code. Extraction approval remains the
   blocker.
3. **T-004 (version diff).** The FAT/entry tables give a structural diff anchor:
   which files changed size vs only moved, and the +14-cluster insertion in 2.00.
4. **FAT2 question.** If a future runtime question arises, the static fact to carry
   forward is: FAT1 authoritative, FAT2 a pristine template in all four images.

---

## 13. Change log

- 2026-11-11: new file (T-007). Read-only parse of both FAT16 volumes in all four
  images; H3 PASS; A:/B: mapping settled; FAT2 mirror deviation characterised;
  parser `scripts/firmware-format/fat_parse.py` added. No extraction, no execution.
