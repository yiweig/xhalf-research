# T-376 STEP 3 — the release-notes side angle: what changed between the held firmware versions, and where

**Task:** T-376 (Linear `XHF-611`), STEP 3 · **Date:** 2026-12-11 · **Mode:** offline, read-only
**Scope:** the priority pair **1.20 → 1.30**, the secondary pair **1.30 → 2.00**, a container-part
split for both, an APP-relative changed-region map, and a cross-check of the changed regions
against the hunt's named structures. No camera, no USB, no live work, no extraction, no
execution of firmware bytes, no Linear writes.

**Release-notes provenance:** the item list used below is the research lead's check of
Fujifilm's official X half firmware page on **2026-12-11** (pinned in `XHF-611`). No web
fetch was made in this session. The 1.01 notes mention a lever-operated thumbnail bug, but
**1.01 is undiffable** (no 1.00 image is held); it is out of scope here.

**Tool:** `tests/t376-diff-app.py` (new, deterministic, stdlib only, read-only),
SHA-256 `bd117da8a4726f283d6c696539dd83d70938e3c795625faac7d2c47922a747d9`.
All ranges are absolute file offsets or APP-relative offsets in hexadecimal,
end-exclusive `[start, end)`. VAs use the repository's **PROVISIONAL** image-local
mapping `VA = 0x40000000 + APP_offset`; no physical-address claim is made.

---

## 0. Verdict summary

| # | Deliverable | Verdict | Where |
|---|---|---|---|
| 1 | Container-part split, both pairs, with per-part hashes | **PASS** | §2 |
| 2 | 1.20 → 1.30 APP changed-region map (64 KiB delta field, 4 KiB regions) | **PASS** (alignment stable: 69 deltas, 0x0…+0x854C) | §4.2 |
| 3 | 1.30 → 2.00 APP changed-region map | **PASS with a stated limit**: the 2.00 re-layout makes the per-block delta unstable (108 deltas, jumps to −0x29490); the map is a candidate list, not a precise diff | §4.3 |
| 4 | String-level change inventory (new/removed, with offsets) | **PASS** — 1.20→1.30: 270 new / 106 removed; 1.30→2.00: 1006 new / 250 removed | §5 |
| 5 | Cross-check table against the hunt's structures | **PASS** (per-structure, graded; ambiguity declared) | §6 |
| 6 | Per-release-note-item plausibility | **PROVISIONAL / UNKNOWN**, no causality claim | §7 |
| 7 | Single best lead for step 2 | **FUN_4022AAFC (`FilmFilterSubLcdDrawer`) and the 2.00 sub-LCD drawer module** | §9 |

**Headline, priority pair:** the 1.30 APP is **+0x8600 bytes** over 1.20, but it is a
**re-link, not an in-place patch**: only **47/3456** same-offset 4 KiB blocks are equal
(1.4 %). At the measured layout deltas the byte identity is **≈80.2 % (lower bound,
sampled)**; **48 changed regions ≥ 0x4000 B** total **0x1FB000 B (2.08 MiB)** of the
13.8 MiB APP. The changed regions are concentrated in code (VA `0x403E…`–`0x405…`) and in
two rodata/string regions (VA `0x40AD…`–`0x40B2…`). The first stage, HDR1/HDR2 and
DRAMPAR3V are untouched.

**Headline, secondary pair:** 2.00 is **+0xB0800 bytes** over 1.30 and a much heavier
re-layout: **≈61.7 %** sampled identity, **67** changed regions totalling **0x502000 B
(5.25 MiB)**. The regions include **all** of the named structures (they are 2.00 VAs), so
"overlap" here is weak evidence; the reliable 2.00 signal is the **string/function
inventory** (SOFT GLOW, 12/24-frame UI, the new sub-LCD film/filter drawer).

**Single best lead (details in §9):** the 2.00-only `FilmFilterSubLcdDrawer`
(`FUN_4022AAFC`) and the parallel `ViewMenuOsdSubFilmMenuDraw2` (`FUN_402297E0`) in the
sub-LCD drawer module, VA `[0x40203000, 0x40233000)` — the same module whose drawers
`FUN_405621D4` tail-calls; `FUN_4022AAFC`'s address is installed in a 2.00 descriptor
table word at `0x4020F168`.

---

## 1. Inputs and identity

| Version | Path | Bytes | SHA-256 | `SHA256SUMS` |
|---|---|---|---:|---|
| 1.20 | `firmware/original/1.20/FPUPDATE.DAT` | 163,727,242 (`0x9C2478A`) | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` | OK |
| 1.30 | `firmware/original/1.30/FPUPDATE.DAT` | 163,630,698 (`0x9C0CE6A`) | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` | OK |
| 2.00 | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 (`0x9E1D66A`) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | OK |

Hashes were re-computed in this session and match both the on-disk `SHA256SUMS` and the
values recorded by T-004 / T-339 / the container map. Source: owner-supplied images under
`firmware/original/`; directory labels are owner-authoritative. **No in-file release
identifier exists** (T-004 §1): the only per-version plaintext numbers are the `firstburn`
values, which do not map onto the labels. That does not affect a byte diff, but no changed
range below is tied to a release number by reading the image — the tie comes only from the
official notes and the string content.

---

## 2. Container-part split (T-339 11-part tiling, generalised)

The header/pointers are re-read and validated for every image: `SUNP BURN FILE` magic,
six header pointers landing on their expected magic, `HDR3 + 0x20 + count×0x70 ==
DRAMPAR3V`, and `content_len + 0x500 == file size` for the trailer-bearing versions.
All checks pass 3/3.

| Part | 1.20 range | 1.30 range | 2.00 range | 1.20→1.30 | 1.30→2.00 |
|---|---|---|---|---|---|
| P0 header | `[0x0,0x200)` | same | same | **DIFF** (pointer values, `0x1FC`) | **DIFF** |
| P1 updater (first stage) | `[0x200,0xA2C00)` | same | same | **identical** `4bdcdb06…` | **identical** |
| P2 HDR1 | `[0xA2C00,0xA3C00)` | same | same | **identical** `561cf769…` | **identical** |
| P3 HDR2 | `[0xA3C00,0xA3D20)` | same | same | **identical** `69edc523…` | **identical** |
| P4 volume A (`RO_RES`) | `[0xA3D20,0x78A3D20)` | same | same | **DIFF** | **DIFF** |
| P5 volume B (`USER_RES`) | `[0x78A3D20,0x82A3D20)` | same | same | **DIFF** (3 × 4 KiB cells) | **identical** `b8827f21…` |
| P6 linux raw (zImage+SquashFS) | `[0x82A3D20,0x8EA3D20)` | `[0x82A3D20,0x8E83D20)` | `[0x82A3D20,0x8FE3D20)` | **DIFF** (size −0x20000) | **DIFF** (size +0x160000) |
| P7 APP | `[0x8EA3D20,0x9C23320)` | `[0x8E83D20,0x9C0B920)` | `[0x8FE3D20,0x9E1C120)` | **DIFF** | **DIFF** |
| P8 HDR3 | `[0x9C23320,0x9C23B90)` | `[0x9C0B920,0x9C0C270)` | `[0x9E1C120,0x9E1CA70)` | **DIFF** (19→21 records) | **identical** `7cd46e1e…` |
| P9 DRAMPAR3V | `[0x9C23B90,0x9C2428A)` | `[0x9C0C270,0x9C0C96A)` | `[0x9E1CA70,0x9E1D16A)` | **identical** `97cc52ee…` | **identical** |
| P10 trailer | `[0x9C2428A,0x9C2478A)` | `[0x9C0C96A,0x9C0CE6A)` | `[0x9E1D16A,0x9E1D66A)` | **DIFF** | **DIFF** |

**Standing-rule check:** the first stage P1, HDR1, HDR2 and DRAMPAR3V are **byte-identical
in all three versions** (CONFIRMED). The NAND reserved-block header (inside HDR2/HDR1) is
also unchanged. No part of this task touched them.

**Container-level 1.30 changes that are small and human-readable (CONFIRMED):**
- HDR3 record count 19 → 21; the two added records are
  `B:\USER_RES\LOG_DSC0.BIN` and `B:\USER_RES\LOG_FMT0.BIN` (records 19 and 20).
- Volume B differs in exactly three 4 KiB cells: `0x78A3D20` (boot/FAT area),
  `0x78B1D20` (root directory, where the new `LOG_DSC0BIN` and `LOG_FMT0BIN` 8.3 entries
  appear next to `UIDATA.BIN`/`RES_JPG`), and `0x78B2D20`.
- Volume A block equality: **27772/30720 4 KiB blocks equal (90.4 %)** for 1.20→1.30;
  **3663/30720 (11.9 %)** for 1.30→2.00 (2.00 rewrites most of the resource volume).

---

## 3. Method for the APP map — and its limits (read this before using the numbers)

The APP images are re-linked between releases. A function that is source-identical but
carries a relocated `BL` or literal-pool word is *not* byte-identical, and it sits at a
different APP-relative offset. A same-offset block comparison is therefore almost useless
inside the APP (1.20→1.30: 47 equal 4 KiB blocks out of 3456).

`tests/t376-diff-app.py appmap` therefore:

1. reads each APP slice `[app_ptr, hdr3)` in place from the container (no extraction);
2. runs content-defined chunking (64 B min, 256 B average, 4 KiB max, fixed gear table)
   and matches identical chunks to obtain long preserved runs;
3. for every **64 KiB block of image B**, evaluates a small candidate set of layout deltas
   `delta = B_off − A_off` drawn from the nearest preserved runs, scores 12 sampled
   256-byte windows at each, and keeps the best;
4. reports `(B_block, delta, equality)` and derives 4 KiB blocks whose equality at that
   delta is < 0.5; contiguous runs of such blocks (≥ 0x4000 B) are **changed regions**.

**Limits, stated plainly.**
- A block **permuted** rather than shifted, or containing an insertion inside it, scores
  low by construction and is reported as changed. The map is a **candidate-region map**.
- Relocated constants count as changed bytes. Source-identical code typically scores
  **0.85–0.95**, not 1.0; a genuine edit lowers it further.
- The delta is **piecewise constant per block**; the exact delta at a given VA can differ
  by a few bytes from the block delta. The per-structure cross-check in §6 therefore uses
  a **string-anchored local delta** (the same string reference in both versions), not the
  block delta.
- **1.30→2.00 is much less stable than 1.20→1.30.** The block equality distribution and
  delta spread below show this; the secondary map is a coarse candidate list.

---

## 4. APP changed-region maps

### 4.1 Priority pair 1.20 → 1.30

- A: `[0x8EA3D20,0x9C23320)`, len `0xD7F600`, SHA-256 `85d6d280…`
- B: `[0x8E83D20,0x9C0B920)`, len `0xD87C00`, SHA-256 `34034d7d…`
- Size delta **+0x8600**.
- 64 KiB blocks: **217** total, **182** with equality ≥ 0.50, **130** ≥ 0.90, **35** < 0.50.
- Sampled identical bytes (lower bound): **11,373,661 / 14,187,520 = 80.17 %**.
- Layout deltas: **69 distinct**, range **+0x0 … +0x854C**. Most common:
  `+0x64C8` (41 blocks), `+0xC88` (24), `+0x6000` (19), `+0x8380` (16), `+0x82C0` (13).
  The delta grows in steps across the image, i.e. a cumulative insertion/re-link model.
- Changed regions: **48** regions ≥ 0x4000 B, total **0x1FB000 B**.

Top changed regions (B = 1.30 APP-relative offset → VA):

| # | 1.30 APP range | Len | 1.30 VA range | Note |
|---|---|---|---|---|
| 1 | `[0xB12000,0xB2C000)` | 0x1A000 | `[0x40B12000,0x40B2C000)` | rodata/string region; `EnterPbMenuPrintEdit` string and other 1.30-new names live here |
| 2 | `[0xAD4000,0xAE8000)` | 0x14000 | `[0x40AD4000,0x40AE8000)` | rodata; 1.30-new `FilmCam_DeleteCurEmptyFolder`, `FilmCamMode_ModifyMgmtFile…`, `APER Lever rsl` strings |
| 3 | `[0x573000,0x586000)` | 0x13000 | `[0x40573000,0x40586000)` | code |
| 4 | `[0x3EA000,0x3FA000)` | 0x10000 | `[0x403EA000,0x403FA000)` | code; the 1.30 code that references `** CARD LOCK` / `MSG_KEY_L2` sits at `0x403EDD94`/`0x403EDE58` |
| 5 | `[0x596000,0x5A5000)` | 0xF000 | `[0x40596000,0x405A5000)` | code; `CommBtPairMenuCreator` (`FUN_404E3BAC` family) at `0x405A09B8` |
| 6 | `[0x683000,0x692000)` | 0xF000 | `[0x40683000,0x40692000)` | code |
| 7 | `[0x1F8000,0x205000)` | 0xD000 | `[0x401F8000,0x40205000)` | code |
| 8 | `[0x403000,0x410000)` | 0xD000 | `[0x40403000,0x40410000)` | code |
| 9 | `[0x429000,0x436000)` | 0xD000 | `[0x40429000,0x40436000)` | code; `FilmCamMode_ModifyMgmtFile…` ref at `0x4042A628` |
| 10 | `[0x466000,0x473000)` | 0xD000 | `[0x40466000,0x40473000)` | code; `1stJPG_H` refs (playback open family) at `0x4047063C`/`0x40470A10` |
| 11 | `[0x4E6000,0x4F3000)` | 0xD000 | `[0x404E6000,0x404F3000)` | code; DirectPrint BT-interface ref `0x404EE7B8` |
| 12 | `[0x50B000,0x518000)` | 0xD000 | `[0x4050B000,0x40518000)` | code; `LeaveUIPlaybackGroup` ref `0x4050D848` |
| 13 | `[0x5AD000,0x5BA000)` | 0xD000 | `[0x405AD000,0x405BA000)` | code |
| 14 | `[0x418000,0x424000)` | 0xC000 | `[0x40418000,0x40424000)` | code; `APER Lever rsl` ref at `0x4041F7E0`. The 2.00 L2-arm VA `0x4041C884` falls numerically inside this window, but the arm's 1.30 address is **not** resolved (see §6); the L2-family 1.30 anchor is in `[0x403EA000,0x403FA000)` |
| 15 | `[0x4B0000,0x4BB000)` | 0xB000 | `[0x404B0000,0x404BB000)` | **the 1.30-new sub-LCD film/filter menu drawers (`ViewMenuOsdSub*MenuDraw` refs at `0x404B9E54`, `0x404BA4AC`, `0x404BA6B8`, `0x404BAFF0`)** |

(The complete 48-region list is printed by the tool; the table keeps the largest and the
ones that matter to the hunt.)

### 4.2 Secondary pair 1.30 → 2.00 — coarse, and why

- A: `[0x8E83D20,0x9C0B920)`, len `0xD87C00`
- B: `[0x8FE3D20,0x9E1C120)`, len `0xE38400`
- Size delta **+0xB0800**.
- 64 KiB blocks: **228**; **89** ≥ 0.90, **55** 0.50–0.90, **84** < 0.50.
- Sampled identical bytes: **9,198,697 / 14,910,464 = 61.69 %** (lower bound).
- Layout deltas: **108 distinct**, range **−0x29490 … +0xF2DFC**; top `−0x16FB8` (41
  blocks), `+0xAB550` (12), `+0x3AB90` (11), `+0xD140` (8). The large negative and
  positive jumps are the signature of **section re-ordering**, not a simple insertion
  model; the per-block delta is therefore not trustworthy in every block.
- Changed regions: **67** regions ≥ 0x4000 B, total **0x502000 B**. Treat as a candidate
  list only.

Top changed regions (B = 2.00 APP-relative → VA):

| # | 2.00 APP range | Len | 2.00 VA range | Contains (2.00 VA) |
|---|---|---|---|---|
| 1 | `[0x44A000,0x503000)` | 0xB9000 | `[0x4044A000,0x40503000)` | `SnapOneHold_Create` `0x404A04F8`, `FUN_404E3BAC` `0x404E3BAC`, `FilmCamModeDrawer` `0x404B25B0` |
| 2 | `[0xA3B000,0xAB0000)` | 0x75000 | `[0x40A3B000,0x40AB0000)` | rodata (string/icon region) |
| 3 | `[0x400000,0x449000)` | 0x49000 | `[0x40400000,0x40449000)` | **`FUN_4041AB6C` `0x4041AB6C`, the L2 arm `[0x4041C884,0x4041CB00)`, `FUN_404470BC` `0x404470BC`** |
| 4 | `[0x203000,0x233000)` | 0x30000 | `[0x40203000,0x40233000)` | **the sub-LCD drawer module: `FUN_402294D4`, `FUN_402298E0`, `FUN_4022A338`, `FUN_4022AAFC` (`FilmFilterSubLcdDrawer`), `FUN_402297E0` (`…Draw2`), and the descriptor table at `0x4020F100…`** |
| 5 | `[0x584000,0x5B0000)` | 0x2C000 | `[0x40584000,0x405B0000)` | code |
| 6 | `[0xB8F000,0xBBA000)` | 0x2B000 | `[0x40B8F000,0x40BBA000)` | **the 2.00 FSIM icon pointer table `0x40B957C0` and its 14 path strings** |
| 7 | `[0x908000,0x930000)` | 0x28000 | `[0x40908000,0x40930000)` | code/data |
| 8 | `[0x511000,0x538000)` | 0x27000 | `[0x40511000,0x40538000)` | code |
| 9 | `[0xA11000,0xA34000)` | 0x23000 | `[0x40A11000,0x40A34000)` | rodata |
| 10 | `[0x158000,0x178000)` | 0x20000 | `[0x40158000,0x40178000)` | code |
| 11 | `[0x0B9000,0x0D5000)` | 0x1C000 | `[0x400B9000,0x400D5000)` | code |
| 12 | `[0x601000,0x61B000)` | 0x1A000 | `[0x40601000,0x4061B000)` | code |

---

## 5. String-level change inventory (the semantic layer)

The tool extracts printable ASCII runs ≥ 8 bytes with ≥ 6 letters and ≤ 8 % binary-ish
glyphs. This filters instruction/data false positives; counts are unique strings.

| Pair | Unique in A | Unique in B | New in B | Removed | Common |
|---|---:|---:|---:|---:|---:|
| 1.20 → 1.30 | 32,950 | 33,114 | **270** | 106 | 32,844 |
| 1.30 → 2.00 | 33,114 | 33,870 | **1,006** | 250 | 32,864 |

Exact offsets are APP-relative; add `0x40000000` for the VA. The strings that bear on the
pinned release-notes items are listed in §5.1 (1.30) and §5.2 (2.00). **A string appearing
in a version proves the feature/name is present in that build; it does not prove which code
implements the behaviour.**

### 5.1 1.30-new strings relevant to the 1.30 items

| String | 1.30 APP off | 1.30 VA | Code ref(s) (absolute-address loads) | Item |
|---|---|---|---|---|
| `ViewMenuOsdSubFilmMenuDraw` | `0xAF46C5` | `0x40AF46C5` | `0x404B9E54` | film/filter menu drawer (film-lever UI family) |
| `ViewMenuOsdSubFilterMenuDraw` | `0xAF471A` | `0x40AF471A` | `0x404BA4AC` | as above |
| `ViewMenuOsdSubFilter1MenuDraw` | `0xAF4754` | `0x40AF4754` | `0x404BA6B8` | as above |
| `ViewMenuOsdSubFilter2MenuDraw` | `0xAF4790` | `0x40AF4790` | `0x404BAFF0` | as above |
| `PlaybackOsdMainDrawIconPrintShortcut` | `0xAEF915` | `0x40AEF915` | `0x4049C818` | playback icon / Direct Print shortcut (item 6) |
| `EnterPbMenuPrintEdit` | `0xB17DAE` | `0x40B17DAE` | `0x4058A7AC` | print edit menu (item 6) |
| `BTInterface_DirectPrint_SetTerminalInfoReq` | `0xB009EE` | `0x40B009EE` | `0x404EE7B8` | Direct Print BT interface (item 6) |
| `BTInterface_DirectPrint_SetTerminalInfoRes` | `0xB00A19` | `0x40B00A19` | — | as above |
| `A:\RO_RES\PNG\ICON_MAIN\PLAY\ICO_MAIN_PLAY_INSTAXDIRECT_NORMAL.PNG` | `0xAF1B5D` | `0x40AF1B5D` | no ABS ref (table/base-offset use) | the Direct Print playback icon (item 6) |
| `…ICO_MAIN_PLAY_INSTAXDIRECT_PRESSED.PNG` | `0xAF1B19` | `0x40AF1B19` | — | as above |
| `*** FilmCam_DeleteCurEmptyFolder, nRet: %d` | `0xAD7953` | `0x40AD7953` | no ABS ref | Film Camera exit flow (item 7) |
| `FilmCamMode_ModifyMgmtFile_CancelGetting` | `0xAD6EA5` | `0x40AD6EA5` | `0x4042A628` | Film Camera exit flow (item 7) |
| `---- LeaveUIPlaybackGroup ---(%u, uimode:0x%04X)` | `0xB0903F` | `0x40B0903F` | `0x4050D848` | playback/mode exit (items 4/7) |
| `---- LeaveUIPlaybackGroup222 ---(0x%04X)` | `0xB09072` | `0x40B09072` | — | as above |
| `[32mMSG_UI_PLAYBACK_START_SCROLL_EFFECT [%d]` | `0xB0923A` | `0x40B0923A` | — | playback scroll (item 4) |
| `APER Lever rsl: %d` (present in all versions) | `0xAD66BC` (1.30) | `0x40AD66BC` | `0x4041F7E0` | lever-adjacent code (item 3) |

The four `ViewMenuOsdSub*MenuDraw` names are **absent from 1.20** (0 occurrences) and
present once in 1.30 — a clean insertion at the 1.30 release. Their code refs are all in the
1.20→1.30 changed region `VA [0x404B0000,0x404BB000)`, whose layout delta step is **+0x344**
(≈ 836 B net growth across the region). This is the strongest *semantic* anchor in the
priority pair: a new sub-LCD film/filter menu-drawer family, inserted in the same release
whose notes change the film lever and the playback screen.

### 5.2 2.00-new strings relevant to the 2.00 items

| String | 2.00 APP off | 2.00 VA | Code ref(s) | Item |
|---|---|---|---|---|
| `A:\RO_RES\PNG\ICON_MAIN\PATORONE\ICON_MAIN_PATORONE_FILTER2_SOFTGLOW.PNG` | `0xB3A589` | `0x40B3A589` | no ABS ref | SOFT GLOW filter asset (item 1) |
| `A:\RO_RES\PNG\ICON_MAIN\PLAY\ICO_MAIN_PLAY_FILTER2_SOFTGLOW.PNG` | `0xBC1B2B` | `0x40BC1B2B` | — | SOFT GLOW playback asset (item 1) |
| `A:\RO_RES\PNG\PARTS_CONTACT\ICO_SHEET_SOFTGLOW_N.PNG` | `0xBB18DA` | `0x40BB18DA` | — | SOFT GLOW contact-sheet asset (item 1) |
| `FilmFilterSubLcdDrawer psViewEffect->nXFilterSelect:%u` | `0xB23AD8` | `0x40B23AD8` | literal-pool word `0x4022AAE8` immediately before `FUN_4022AAFC` (loaded by it) | sub-LCD film-filter drawer (item 1) |
| `FilmFilterSubLcdDrawer CurXFilterSelect:%u` | `0xB23B10` | `0x40B23B10` | `0x4022AAFC` literal pool | as above |
| `View_PreviewInfoFilmSimulationFilter2` | `0xB1E136` | `0x40B1E136` | `0x40211398` | film-sim preview info (item 1) |
| `ViewMenuOsdSubFilmMenuDraw2` | `0xB21F0E` | `0x40B21F0E` | literal-pool word `0x402298D0`, 8 B past the end of `FUN_402297E0` (from which it is loaded) | second film menu drawer (item 1) |
| `ViewMenuOsdSubFilmMenuCfg2` | `0xB2177E` | `0x40B2177E` | `0x40220A30` | film menu config (item 1) |
| `ViewMenuOsdSubFilterMenuDraw2` | `0xB21F65` | `0x40B21F65` | literal-pool word `0x4022A110`, just past `FUN_40229F34` (from which it is loaded) | second filter menu drawer (item 1) |
| `FilmCamCfgMenuVirtualKeyCb_Film12` | `0xBAFBB6` | `0x40BAFBB6` | `0x404B170C` | 12-frame option (item 2) |
| `FilmCamCfgMenuVirtualKeyCb_Film24` | `0xBAFBD8` | `0x40BAFBD8` | `0x404B1730` | 24-frame option (item 2) |
| `…ICON_MAIN_FILMMODE_SHOTNUM_12_NEW_NORMAL.PNG` | `0xB3E6E9` | `0x40B3E6E9` | no ABS ref | 12-frame icon (item 2) |
| `…ICON_MAIN_FILMMODE_SHOTNUM_24_NEW_NORMAL.PNG` | `0xB3E737` | `0x40B3E737` | — | 24-frame icon (item 2) |

`SOFTGLOW` occurs **0 times** in 1.20 and 1.30 and 6+ times in 2.00; `FilmFilterSubLcdDrawer`
occurs **0 times** before 2.00. The 12/24 frame names and icons are likewise 2.00-only.
The 2.00 `FilmCamCfgMenuVirtualKeyCb_Film12/24` refs are in the changed region
`VA [0x4044A000,0x40503000)`; the SOFT GLOW/film-filter strings are in the changed rodata
regions `VA [0x40B18000,0x40B27000)` and `[0x40B33000,0x40B4A000)`.

### 5.3 A clean structural insertion in 1.30: the playback handler name blob

The `PB_*` handler-name blob (the region beginning `PB_WaitForUpdateParaReady`,
`PB_DrawFilmSimuFilter`, …) is at APP `0xAFEAEE` in 1.20 and `0xB06422` in 1.30. It is
**name-for-name identical except for one inserted name**: `PB_MainUpdateBtConnectionInfo`
at 1.30 APP `0xB0656C`, between `PB_Is2in1Avaliable` and `PBMode_ThumbMenuNxNEnter`. This
is a CONFIRMED (bytes) 1.30 insertion into the playback handler namespace. It is consistent
with the 1.30 playback-screen items (4/6) and with the Direct Print / Bluetooth feature
work, but it is **not** a proof that this specific handler implements them.

---

## 6. Cross-check against the hunt's known structures

The hunt's structures are named at **2.00 VAs**. Two independent checks are made:

- **(D) Direct 2.00 overlap** — is the structure's 2.00 VA inside a changed region of the
  **1.30→2.00** pair? This needs no address translation and is exact at the region level.
- **(A) 1.20→1.30 anchored identity** — the structure's identifying string is located in
  both 1.20 and 1.30; the same reference in both gives a **local layout delta**. A ±0x800
  byte window around the reference is compared at that delta. This measures whether the
  code *around the structure's string anchor* changed at 1.30. It does **not** locate the
  structure's exact sub-range in 1.30 when the function layout changed (L2 arm).

### 6.1 The table

| Structure (2.00) | 2.00 range | (D) 1.30→2.00 changed region | (A) 1.20→1.30 local identity at the string anchor | Grade |
|---|---|---|---|---|
| `FUN_4041AB6C` (L2-arm family) | `[0x4041AB6C,0x4041BB1C)` | `[0x40400000,0x40449000)` | anchor `** CARD LOCK`: 1.20 ref `0x403ED038` → 1.30 `0x403EDD94`, delta **+0xD5C**, identity **0.81** | **CONFIRMED overlap; PROVISIONAL change** (19 % of the window differs) |
| **L2 arm** | `[0x4041C884,0x4041CB00)` | `[0x40400000,0x40449000)` | family anchor above; the arm's own 1.30 offset is **not resolved** (intra-function offset not proven) | **D: CONFIRMED overlap; A: UNKNOWN for the arm itself** |
| `SnapOneHold_Create` | `[0x404A04F8,0x404A08B8)` | `[0x4044A000,0x40503000)` | anchor `<<<< SnapOneHold_Create`: 1.20 `0x40442DC0` → 1.30 `0x404451FC`, delta **+0x243C**, identity **0.92** | largely unchanged at 1.30 (PASS); rewritten/re-laid-out by 2.00 |
| `FSIM` icon pointer table | `[0x40B957C0,0x40B957F8)` (14 pointers) | `[0x40B8F000,0x40BBA000)` | 1.20/1.30 use `A:\RO_RES\...PATORONE\...FSIM_*.PNG` strings referenced from code (`0x4047C38C`/`0x405CB0AC` in 1.20; `0x4047F4C4`/`0x405D11E8` in 1.30); 2.00 adds the 14-entry pointer table at `0x40B957C0` pointing to `A:\RO_RES\PNG\FIC\FSIM\*.PNG` (PRO/VE/AT/CC/RE/NEHI/NEST/CNEG/NNEG/ER/EB/AR_S/MONO/SE) | **CONFIRMED bytes; the icon-table layout changed at 2.00** (PROVISIONAL semantics) |
| sub-LCD byte/name blob (`PB_*`) | `[0x40BD5984,0x40BD602D)` | `[0x40BC9000,0x40BD7000)` | blob at 1.20 `0xAFEAEE` / 1.30 `0xB06422`; one name inserted at 1.30 (`PB_MainUpdateBtConnectionInfo`) | **CONFIRMED 1.30 insertion; overlap with 2.00 change CONFIRMED** |
| `FUN_404E3BAC` (dispatch) | `[0x404E3BAC,0x404E3C60)` | `[0x4044A000,0x40503000)` | anchor `CommBtPairMenuCreator`: 1.20 `0x4059AF68` → 1.30 `0x405A09B8`, delta **+0x5A50**, identity **0.91** | unchanged at 1.30 (PASS); re-laid-out at 2.00 |
| `FUN_40561F64` (PB-info → index) | `[0x40561F64,0x405621C8)` | `[0x40554000,0x4056C000)` | anchor `PB_WaitForUpdateParaReady`: 1.20 `0x404F71F4` → 1.30 `0x404FB258`, delta **+0x4064**, identity **0.59** | **PROVISIONAL: substantially changed at 1.30 and at 2.00 (0.17)** |
| `FUN_405621D4` (sub-LCD dispatch) | `[0x405621D4,0x405622A8)` | `[0x40554000,0x4056C000)` | no unique string; the exact 2.00 instruction signature `ldrb r1,[r6,#0x1a0]` @`0x4056221C` occurs **once in 2.00 and zero times in 1.20/1.30** (DETECTED); a different register/encoding in 1.30 is possible | **D: overlap CONFIRMED; A: UNKNOWN (signature only)** |
| `FUN_404470BC` (playback open) | `[0x404470BC,0x40447344)` | `[0x40400000,0x40449000)` | anchor `1stJPG_H: %d`: 1.20 `0x4046D534` → 1.30 `0x4047063C`, delta **+0x3108**, identity **0.88** | mostly unchanged at 1.30 (PASS); 2.00 identity 0.72 |
| FSIM drawers `0x402294D4`, `0x402298E0`, `0x4022A338` | `[0x402294D4,0x4022A56C)` | `[0x40203000,0x40233000)` | 1.30 has the new `ViewMenuOsdSub*MenuDraw` family at `0x404B9E54…`; the 2.00 `0x4022xxxx` module has no established 1.30 VA (relocated/recompiled) | **D: CONFIRMED overlap; A: UNKNOWN** |
| **`FilmFilterSubLcdDrawer`** | `FUN_4022AAFC` `[0x4022AAFC,0x4022AB3C)` | `[0x40203000,0x40233000)` | name string is **new in 2.00**; no 1.20/1.30 name match | **DETECTED (name) / UNKNOWN (1.30 ancestry)** |
| `FilmCamModeDrawer` | `FUN_404B25B0` `[0x404B25B0,0x404B2724)` | `[0x4044A000,0x40503000)` | string `FilmCamModeDrawer` exists in all versions; its local identity was not measured (not in the pinned list) | D: overlap CONFIRMED; A: UNKNOWN |
Ranges in the "2.00 range" column are the **entry ranges recorded by the 2.00 index**
(`size` field). `FUN_4041AB6C` is a multi-range function (XHF-611 D1): its body extends past
`0x4041BB1C`, including the L2 arm at `0x4041C884`. The index's entry-range convention is
why the arm is listed as a separate row.

| `0x413B5B94` slot | BSS (outside the image) | n/a (no in-image range) | **the slot's address is version-specific**: literal-frequency match gives 1.20 `0x4130F6DC` (945 refs), 1.30 `0x41317D1C` (944), 2.00 `0x413B5B94` (943) | **PROVISIONAL identity (same role, shifted BSS address)** |

### 6.2 What the cross-check does and does not establish

- The named structures' **code areas are inside changed regions in both pairs**. For the
  **1.30→2.00** pair this is nearly tautological (67 regions, 5.25 MiB, and the 2.00
  re-layout moved/rebuilt most of the image). It is a **lead**, not causality.
- The stronger 1.20→1.30 signal is the **anchored local identity**, which separates a
  relocated-but-same function from a rewritten one: `FUN_404E3BAC` 0.91 and
  `SnapOneHold_Create` 0.92 are essentially unchanged at 1.30; `FUN_40561F64` is **0.59**
  and the `ViewOsdSubDrawFilmSimulation` debug drawer is **0.18**; the `APER Lever rsl`
  neighbourhood is **0.12**. These are the code areas the 1.30 release actually rewrote.
- The anchored identity is a **byte metric, not a semantic diff**: a register-allocation
  change or a literal-pool reordering lowers it without a behaviour change. The 0.59 for
  `FUN_40561F64` and 0.18 for the debug drawer should be read as "this neighbourhood was
  rewritten/recompiled", not "this function's behaviour changed".
- The **0.413B5B94 slot itself changed its BSS address in every build** (943/944/945
  references). Any statement of the form "the 68 store sites are at VAs X" is therefore
  **2.00-only**; a 1.30/1.20 census would need its own address (`0x41317D1C` /
  `0x4130F6DC`) and its own disassembly. This is a concrete constraint on using T-370's
  census across versions.

### 6.3 Inverse view: changed region → structures inside it

**1.30→2.00 (2.00 VAs, direct):**

| Changed region (VA) | Structures inside |
|---|---|
| `[0x40400000,0x40449000)` | `FUN_4041AB6C`, **L2 arm**, `FUN_404470BC` |
| `[0x4044A000,0x40503000)` | `SnapOneHold_Create`, `FUN_404E3BAC`, `FilmCamModeDrawer` |
| `[0x40554000,0x4056C000)` | `FUN_40561F64`, `FUN_405621D4` |
| `[0x40203000,0x40233000)` | FSIM drawers `0x402294D4/0x402298E0/0x4022A338`, `FilmFilterSubLcdDrawer`, the `ViewMenuOsdSub*Draw2` functions, the descriptor table at `0x4020F100…` |
| `[0x40B8F000,0x40BBA000)` | FSIM icon pointer table and its 14 path strings |
| `[0x40BC9000,0x40BD7000)` | `PB_*` name blob |

**1.20→1.30 (1.30 VAs, anchored):**

| Changed region (1.30 VA) | Anchor inside |
|---|---|
| `[0x403EA000,0x403FA000)` | `** CARD LOCK` / `MSG_KEY_L2` code (`0x403EDD94`/`0x403EDE58`) — the L2-family function |
| `[0x40418000,0x40424000)` | `APER Lever rsl` ref `0x4041F7E0`; the L2 arm itself is **not** placed in 1.30 (its 2.00 VA is not its 1.30 VA) |
| `[0x404B0000,0x404BB000)` | the 1.30-new `ViewMenuOsdSub*MenuDraw` drawers |
| `[0x404FB000,0x40506000)` | `FUN_40561F64` family (0.59), `PB_DrawFilmSimuFilter` ref |
| `[0x40466000,0x40473000)` | `FUN_404470BC` playback open (0.88) |
| `[0x4047E000,0x40488000)` | `ViewOsdSubDrawFilmSimulation` debug drawer (0.18) |

---

## 7. Per-release-note-item plausibility

The notes are used only to generate hypotheses. "Plausible region" means a changed region
that contains a string or code anchor semantically matching the item; it is **not** proof
that the region implements it.

### 1.30 from 1.20

| Item | Evidence in 1.30 | Plausible changed region | Grade |
|---|---|---|---|
| 3 — pull the Frame Advance Lever during FILM CAMERA MODE | No new string names the lever. The `APER Lever rsl` neighbourhood changed heavily (local identity 0.12 at delta +0x17D0). The 1.30-new `ViewMenuOsdSub*MenuDraw` family is a film-UI insertion. | `[0x40418000,0x40424000)` (lever-adjacent code at 2.00 VA), `[0x404B0000,0x404BB000)` (new drawers) | **PROVISIONAL / UNKNOWN** — code-only change, no string-level proof |
| 4 — movie icon on the nine-frame playback screen | Playback/thumbnail strings changed (`LeaveUIPlaybackGroup`, `MSG_UI_PLAYBACK_*`), `PB_*` handler blob gains `PB_MainUpdateBtConnectionInfo`; no new string explicitly names a "movie icon". | `[0x4050B000,0x40518000)` (LeaveUIPlaybackGroup ref), `[0x40AF...]` playback rodata | **PROVISIONAL** |
| 6 — Direct Print icon on the single-frame playback screen | New `ICO_MAIN_PLAY_INSTAXDIRECT_*.PNG` paths, `PlaybackOsdMainDrawIconPrintShortcut`, `EnterPbMenuPrintEdit`, `BTInterface_DirectPrint_*`; HDR3/volume B add `LOG_DSC0/LOG_FMT0` | `[0x4049C000,0x404A0000)` (shortcut ref), `[0x40588000,0x40590000)` (print edit), `[0x404E6000,0x404F3000)` (BT DirectPrint), `[0x40AEF000,0x40AFB000)` (icon strings) | **CONFIRMED presence; PROVISIONAL code association** |
| 7 — Film Camera mode exit flow | New `FilmCam_DeleteCurEmptyFolder`, `FilmCamMode_ModifyMgmtFile_CancelGetting`, `LeaveUIPlaybackGroup222` | `[0x40AD4000,0x40AE8000)` (strings), `[0x40429000,0x40436000)` (ModifyMgmtFile ref) | **PROVISIONAL** |
| 8 — named bug fixes (2-in-1 swipe, preview flicker) | `K_TUP_RELEASE_SCRAWL` swipe strings, `[32mMSG_UI_PLAYBACK_START_SCROLL_EFFECT`, preview strings | playback/UI code regions | **UNKNOWN** (not separable at this granularity) |

### 2.00 from 1.30

| Item | Evidence in 2.00 | Plausible changed region | Grade |
|---|---|---|---|
| 1 — SOFT GLOW in IMAGE QUALITY SETTING | Three SOFTGLOW icon paths; `FilmFilterSubLcdDrawer`; `View_PreviewInfoFilmSimulationFilter2`; `ViewMenuOsdSubFilmMenuDraw2`; `...Filter2` names | `[0x40203000,0x40233000)` (drawer module), `[0x40B18000,0x40B27000)` / `[0x40B33000,0x40B4A000)` (strings/icons) | **CONFIRMED presence; PROVISIONAL code association** |
| 2 — 12/24-frame FILM CAMERA options | `FilmCamCfgMenuVirtualKeyCb_Film12/24`; 12/24 SHOTNUM icon paths | `[0x4044A000,0x40503000)` (callbacks), `[0x40B33000,0x40B4A000)` (icons) | **CONFIRMED presence; PROVISIONAL code association** |
| 3 — responsiveness | no unique string | — | **UNKNOWN** |
| 4 — minor fixes | no unique string | — | **UNKNOWN** |

**One honest negative:** the diff does **not** name a function that implements the film
lever review draw. It narrows the search to the sub-LCD film/filter drawer module and gives
the version at which each drawer family appeared; it cannot identify the runtime-registered
call site.

---

## 8. Additional lead discovered while cross-checking (2.00 only)

In 2.00, the literal address of `FUN_4022AAFC` (`0x4022AAFC`, the `FilmFilterSubLcdDrawer`
logger) occurs **exactly once in the image**, as a data word at **`0x4020F168`**:

```
0x4020F160  0x40D65418
0x4020F164  0x402121E4
0x4020F168  0x4022AAFC   <- FilmFilterSubLcdDrawer
0x4020F16C  0x4021C8F0
```

This is inside a 4-word-strided table of code pointers at `0x4020F100…` (the same region
also contains entries such as `{0x40E6592C, 0x40209784, 0x4022CF9C, 0x4021B474}`). In
1.30 the same VA (`0x4020F0xx`) is **code**, not this table — so the table is 2.00-specific
at this address (the whole 2.00 module was re-laid out). **What the table is (view
descriptor, menu registry, or other) is UNKNOWN.** It is a lead for step 2: a compile-time
pointer installation is exactly the kind of registration that can precede the runtime
`[descriptor+0x20]` callback, and `FUN_4022AAFC` is a 2.00-new sub-LCD film-filter drawer.
The word immediately before the table area, `0x4020F0F8 = 0x40B1F636`, points to the
printable string `UI>ViewSubMenu_Create [%d]`; that is **consistent with** a view/sub-menu
registration area but does **not** prove the table's role (DETECTED, not CONFIRMED).
**Alternative explanation:** the table is an unrelated menu/creator registry and the
`FUN_4022AAFC` entry is a logging-callback slot.

Related call chain (all 2.00, index-derived, direct `BL` only):

```
FUN_40208CB0  "ViewMenuFilmSimuFilterDrawer"
      -> FUN_4022AAFC  "FilmFilterSubLcdDrawer"  (table word at 0x4020F168)
            -> FUN_4022A5A4  logs nFilmSimulationSelect / nMenuFilmFilter
                  <- also called by FUN_404B25B0 "FilmCamModeDrawer"
FUN_402297E0  "ViewMenuOsdSubFilmMenuDraw2"   (no direct BL caller in the index)
FUN_40229F34  "ViewMenuOsdSubFilterMenuDraw2" (caller 0x4021117C)
```

Caveat: the index records **direct `BL`/`BLX(imm)` only**; "no caller" for `FUN_402297E0`
means no *indexed direct* caller, not "never called". The address-table entry above is a
non-`BL` installation, which is why it does not appear as a caller.

---

## 9. Single best next experiment

**Disassemble, in the 2.00 slice, `FUN_4022AAFC` (`FilmFilterSubLcdDrawer`) and
`FUN_402297E0` (`ViewMenuOsdSubFilmMenuDraw2`), and trace who installs their addresses —
starting with the descriptor word at `0x4020F168` and the caller `FUN_40208CB0`
(`ViewMenuFilmSimuFilterDrawer`).**

Why this one:
- It is the only 2.00-new drawer whose *name* is the sub-LCD film-filter draw itself.
- It sits in the exact module (`VA [0x40203000,0x40233000)`) whose drawers `FUN_405621D4`
  tail-calls (`0x402294D4`, `0x402298E0`, `0x4022A338`) — the F118 read path.
- Its address is **installed as a data word** (not reached by a direct `BL`), which is the
  same registration shape the hunt is looking for; the table at `0x4020F100…` is the
  concrete place to check for the `[descriptor+0x20]` draw-callback pattern.
- It is 2.00-only by name, and 2.00 is the release whose notes add SOFT GLOW and the
  12/24-frame film options — the release that reworked this whole module.

A scoped negative is acceptable: if neither function is reachable from the lever-review
view descriptor, record the exact ranges/tools and move to the next candidate (the
`FilmCamModeDrawer` call chain `FUN_404B25B0 -> FUN_4022A5A4`).

---

## 10. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

# hashes + container-part split (all three held versions)
python3 tests/t376-diff-app.py parts 1.20 1.30 2.00

# APP changed-region maps (writes nothing; ~4 s per pair)
python3 tests/t376-diff-app.py appmap 1.20 1.30 --regions 48
python3 tests/t376-diff-app.py appmap 1.30 2.00 --regions 67

# string-level inventory
python3 tests/t376-diff-app.py strdiff 1.20 1.30
python3 tests/t376-diff-app.py strdiff 1.30 2.00

# structure locator / VA translation (used in §5–§6)
python3 tests/t376-diff-app.py findstr 2.00 "FilmFilterSubLcdDrawer"
python3 tests/t376-diff-app.py findstr 2.00 "ViewMenuOsdSubFilmMenuDraw2"
python3 tests/t376-diff-app.py mapva 1.30 2.00 0x4041C884 0x405621D4
```

The tool never writes to `firmware/original/`, never extracts a component, and never
executes or disassembles bytes. All reads are bounds-checked. `findstr` reports the APP
offset, the VA, and the APP offsets of absolute-address words equal to that VA (a data
word or an `LDR` literal); it does not track computed addresses, base+offset loads, or
`MOVW/MOVT`.

---

## 11. What this report does not claim

- No byte range is claimed to **implement** a release-note item. The mapping from an item
  to a region is a hypothesis with a named string or code anchor, graded above.
- No claim that the 1.20/1.30/2.00 APP images are loaded at `0x40000000` physically; the
  VA base is the repository's PROVISIONAL image-local convention.
- No claim that the block-level changed map is complete: a permuted or in-block-inserted
  region is scored low and listed as changed, so the map **over**-reports change.
- No claim that the 1.30→2.00 map is precise; it is explicitly coarse (108 deltas,
  large negative jumps).
- No re-run of T-370's 68-store-site census on 1.20/1.30. The slot addresses are given;
  the census and its per-site VAs remain 2.00-only.
- No claim about the 1.01 image: there is no 1.00 to diff against.
- No claim about what the 2.00 descriptor table at `0x4020F100…` is beyond "a table of code
  pointers containing `FUN_4022AAFC` at `0x4020F168`".
