# T-506 (XHF-764) — Stage-1 single-shot `.RAW`+`.JPG` build (Phase 1 unsigned + signing splicer)

**Status: Phase 1 offline unsigned build + signing-blob extraction + splicer self-test COMPLETE. HOLD stands: NOT signed, NOT deployed, no card/flash/camera action taken. Deployment requires Phase-2 offline signing (`build/images/t506-V.bin` spliced via `scripts/images/t506_splice_signed.py`), fresh-code independent flash-readiness validation (`T-508`), a critic-approved live session plan, and an explicit owner Tier-3 go.**

Tier-1 offline building only, into git-ignored `build/images/` and the task-owned tracked files below. No Linear writes, no camera/USB/SD-card/Volumes actions, no deployment, and no git commit/push were performed. All Python invocations used `.venv/bin/python3 -B` with `PYTHONDONTWRITEBYTECODE=1`.

## 1. What was built

Exactly **7 declared edits** (**22 declared APP content bytes**; **20 differing APP content bytes**, because the upper 2 bytes `02 eb` of `RAW-2`'s `bl` encoding match stock), **0 cave bytes**, **0 `.bss` bytes**, with all code edits inside **Stage 29**, plus the two builder-owned recomputations (container correction word `0x1FC` and Stage-29 expected checksum word at `0x40000BA4`):

| Edit | Class | APP offset | VA `[start, end)` | Container `[start, end)` | Stock → Candidate | Capstone 5.0.7 ARM disassembly (stock → candidate) |
|---|---|---|---|---|---|---|
| `V1` | `data` | `0x9A0` | `[0x400009A0, 0x400009A1)` | `[0x08FE46C0, 0x08FE46C1)` | `36` → `37` | `FFSD_BRN` rev `'6' → '7'` (NewVer `2.00.07`) |
| `V3` | `code-imm` | `0x486228` | `[0x40486228, 0x40486229)` | `[0x09469F48, 0x09469F49)` | `06` → `00` | `cmp r3, #6` → `cmp r3, #0` (clean menu revert to stock 2.00) |
| `RAW-1` | `code` | `0x49F1D8` | `[0x4049F1D8, 0x4049F1DC)` | `[0x09482EF8, 0x09482EFC)` | `d3e501eb` → `010000ea` | `bl #0x4051892c` → `b #0x4049f1e4` (enter save block directly in `ViewCB_RawData`) |
| `RAW-2` | `code` | `0x49F1E8` | `[0x4049F1E8, 0x4049F1EC)` | `[0x09482F08, 0x09482F0C)` | `5f0102eb` → `080002eb` | `bl #0x4051f76c` → `bl #0x4051f210` (call `.RAW` writer directly, bypassing `0x4051F76C`) |
| `RAW-3` | `code` | `0x51F254` | `[0x4051F254, 0x4051F258)` | `[0x09502F74, 0x09502F78)` | `b437d3e1` → `0230a0e3` | `ldrh r3, [r3, #0x74]` → `mov r3, #2` (force Mode 2 write path without reading COLDDATA) |
| `RAW-4` | `code` | `0x51F450` | `[0x4051F450, 0x4051F454)` | `[0x09503170, 0x09503174)` | `0110a0e3` → `070000ea` | `mov r1, #1` → `b #0x4051f474` (skip VFP toggle + leaky `ClbtClacRawSnr`) |
| `RAW-5` | `code` | `0x51F604` | `[0x4051F604, 0x4051F608)` | `[0x09503324, 0x09503328)` | `b437d3e1` → `0230a0e3` | `ldrh r3, [r3, #0x74]` → `mov r3, #2` (defensively skip Mode 3 footer / NULL deref) |

Every encoded instruction word was verified against stock bytes using Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_ARM`) prior to running the build.

## 2. Provenance table (pinned inputs and build outputs)

### Pinned inputs (verified before use; fail-closed)

| Input | Size (B) | SHA-256 |
|---|---:|---|
| `firmware/original/2.00/FPUPDATE.DAT` (read-only stock) | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| `scripts/images/t469_build_6stage.py` | 70,306 | `d302571214af6c307895dfd186d1d293fef35e119ff4dbacfe73fb68827cd349` |
| `scripts/images/flash_gate.py` | 9,558 | `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0` |
| `owner_pub.pem` | 451 | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` |

### Created deliverables

| Artifact | Tracked / Git-ignored | Size (B) | SHA-256 |
|---|---|---:|---|
| `research/images/t506-raw-stage1-changespec.json` | Tracked | 1,915 | `f8188cdc455490cb64f8b5ac4fd71423aba58508c64bfea4ce9564acf65bc44e` |
| `research/images/t469-raw-stage1-t506-manifest.json` | Tracked | 15,000 | `a84f0622fbb3b1cef5383aa21ef18eb81fe477b64bfd6a8961bde13a1f0e69ba` |
| `scripts/images/t506_splice_signed.py` | Tracked | 34,975 | `090ee1c6904742791224b09a32cf1fb476c2259a677eb313773982f343955a2c` |
| `research/images/T-506-raw-stage1-build.md` | Tracked | — | (this report) |
| `build/images/T-469-raw-stage1-t506-candidate.dat` | Git-ignored | 165,795,434 | `2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2` |
| `build/images/t506-raw-stage1-signed-data.bin` | Git-ignored | 165,795,178 | `e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851` |

Note: `t469_build_6stage.py roundtrip` / `build` also rewrote the git-ignored `build/images/T-469-stock-roundtrip-candidate.dat` (165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`) and `research/images/t469-roundtrip-proof.json` identically (`git status` clean on `t469-roundtrip-proof.json`).

## 3. Exact byte-diff table vs stock (`FPUPDATE.DAT`)

Full-file byte-by-byte comparison between `firmware/original/2.00/FPUPDATE.DAT` and `build/images/T-469-raw-stage1-t506-candidate.dat` yields **26 differing bytes across 9 contiguous runs** (and zero differences anywhere else in the 165,795,434 B container):

| Run | Container range `[start, end)` | Len (B) | APP VA range `[start, end)` | Stock bytes (hex) | Candidate bytes (hex) | Origin |
|---:|---|---:|---|---|---|---|
| 1 | `[0x000001fc, 0x00000200)` | 4 | — (container header) | `c063b203` | `da6ebafa` | Builder correction word (`0x03B263C0` → `0xFABA6EDA`) |
| 2 | `[0x08fe46c0, 0x08fe46c1)` | 1 | `[0x400009a0, 0x400009a1)` | `36` | `37` | `V1` (`'6'` → `'7'`) |
| 3 | `[0x08fe48c4, 0x08fe48c6)` | 2 | `[0x40000ba4, 0x40000ba6)` | `7796` | `e991` | Builder Stage-29 expected word (`0x00009677` → `0x000091E9`; upper `00 00` unchanged) |
| 4 | `[0x09469f48, 0x09469f49)` | 1 | `[0x40486228, 0x40486229)` | `06` | `00` | `V3` (`cmp r3, #6` → `cmp r3, #0`) |
| 5 | `[0x09482ef8, 0x09482efc)` | 4 | `[0x4049f1d8, 0x4049f1dc)` | `d3e501eb` | `010000ea` | `RAW-1` (`b #0x4049f1e4`) |
| 6 | `[0x09482f08, 0x09482f0a)` | 2 | `[0x4049f1e8, 0x4049f1ea)` | `5f01` | `0800` | `RAW-2` (`bl #0x4051f210`; upper `02 eb` identical to stock `5f0102eb`) |
| 7 | `[0x09502f74, 0x09502f78)` | 4 | `[0x4051f254, 0x4051f258)` | `b437d3e1` | `0230a0e3` | `RAW-3` (`mov r3, #2`) |
| 8 | `[0x09503170, 0x09503174)` | 4 | `[0x4051f450, 0x4051f454)` | `0110a0e3` | `070000ea` | `RAW-4` (`b #0x4051f474`) |
| 9 | `[0x09503324, 0x09503328)` | 4 | `[0x4051f604, 0x4051f608)` | `b437d3e1` | `0230a0e3` | `RAW-5` (`mov r3, #2`) |

Sum of differing bytes: `4 + 1 + 2 + 1 + 4 + 2 + 4 + 4 + 4 = 26` bytes (matches `t469_build_6stage.py verify`: `diff vs stock: 9 runs / 26 bytes`). Protected regions (header `[0, 0x1FC)`, UPD `[0x200, 0xA2C00)`, HDR1, HDR2, HDR3, DRAMPar3v, trailer `[0x09E1D16A, 0x09E1D66A)`) and APP `.bss` (`[0x40E37C00, 0x40E68880)`) are 100% byte-identical to stock.

### Stage words and checksums

| Field | Stock | Candidate | Note |
|---|---:|---:|---|
| Container sum `[0, T)` (`T = 0x09E1D16A`) | `0x00000000` | `0x00000000` | Correction word `0x1FC`: `0x03B263C0` → `0xFABA6EDA` |
| Stage 9 (`0x40000B94`) | `0x8e05` | `0x8e05` | Unchanged |
| Stage 11 (`0x40000B98`) | `0xbde6` | `0xbde6` | Unchanged |
| Stage 23 (`0x40000B9C`) | `0xcd8f` | `0xcd8f` | Unchanged |
| Stage 28 (`0x40000BA0`) | `0xd350` | `0xd350` | Unchanged |
| Stage 29 (`0x40000BA4`) | `0x9677` | `0x91e9` | Updated for V3 + RAW-1..RAW-5 |
| Stage 32 (`0x40000BA8`) | `0xb757` | `0xb757` | Unchanged |
| `checksum1` (`APP [0, 0x40000) & 0xFFFF`, NAND `+0x42`) | `0x3828` | `0x3896` | Net `+0x6E` (`V1` `+1` + Stage-29 word `+0x6D`) |
| `checksum2` (`APP [0x40000, 0xE38400) & 0xFFFF`, NAND `+0x44`) | `0x3fa3` | `0x3b15` | Net `-0x48E` (`V3` + `RAW-1..RAW-5`) |

## 4. Verbatim tool outputs

### 4.1 Stock round-trip proof (`t469_build_6stage.py roundtrip`, exit `0`)

```
PASS stock provenance: firmware/original/2.00/FPUPDATE.DAT 165795434 B sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS UPD slice: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 666112 B sha256=4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
PASS APP slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin 14910464 B sha256=80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
PASS machinery pins: t396=06475b5d35a9f393... t339=b63c85329f7f9b98... inventory=9aab0148c71402b9...
PASS byte decode: 86 instruction pins + 16 literal pins
PASS decode: entry ranges + stage bands + hole tile [0x20000,0xE38400) exactly
PASS round-trip (a): 11-part decomposition/reassembly sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS round-trip: part hashes == T-339 parts-inventory.json
PASS round-trip (b): header + UPD slice + middle + APP slice + tail sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS round-trip (c): build/images/T-469-stock-roundtrip-candidate.dat sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68 (streaming byte compare clean)
PASS round-trip proof written: research/images/t469-roundtrip-proof.json
```

### 4.2 Unsigned build (`t469_build_6stage.py build research/images/t506-raw-stage1-changespec.json`, exit `0`)

```
PASS stock provenance: firmware/original/2.00/FPUPDATE.DAT 165795434 B sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS UPD slice: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 666112 B sha256=4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
PASS APP slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin 14910464 B sha256=80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
PASS machinery pins: t396=06475b5d35a9f393... t339=b63c85329f7f9b98... inventory=9aab0148c71402b9...
PASS byte decode: 86 instruction pins + 16 literal pins
PASS decode: entry ranges + stage bands + hole tile [0x20000,0xE38400) exactly
PASS round-trip (a): 11-part decomposition/reassembly sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS round-trip: part hashes == T-339 parts-inventory.json
PASS round-trip (b): header + UPD slice + middle + APP slice + tail sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS round-trip (c): build/images/T-469-stock-roundtrip-candidate.dat sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68 (streaming byte compare clean)
PASS round-trip proof written: research/images/t469-roundtrip-proof.json
PASS build: build/images/T-469-raw-stage1-t506-candidate.dat 165795434 B sha256=2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2
PASS manifest: research/images/t469-raw-stage1-t506-manifest.json
--- verify: built-candidate sha256=2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2
    container sum: a=0x00000000 b=0x00000000 0x1FC=0xfaba6eda (required 0xfaba6eda)
    stage 9 (entry): recomputed=0x8e05 present=0x8e05 read@0x40000b94 [OK ]
    stage        11: recomputed=0xbde6 present=0xbde6 read@0x40000b98 [OK ]
    stage        23: recomputed=0xcd8f present=0xcd8f read@0x40000b9c [OK ]
    stage        28: recomputed=0xd350 present=0xd350 read@0x40000ba0 [OK ]
    stage        29: recomputed=0x91e9 present=0x91e9 read@0x40000ba4 [OK ]
    stage        32: recomputed=0xb757 present=0xb757 read@0x40000ba8 [OK ]
    checksum1=0x3896 checksum2=0x3b15
    diff vs stock: 9 runs / 26 bytes
    verdict: PASS
```

### 4.3 Standalone verify (`t469_build_6stage.py verify build/images/T-469-raw-stage1-t506-candidate.dat`, exit `0`)

```
PASS stock provenance: firmware/original/2.00/FPUPDATE.DAT 165795434 B sha256=3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
PASS UPD slice: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin 666112 B sha256=4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
PASS APP slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin 14910464 B sha256=80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
PASS machinery pins: t396=06475b5d35a9f393... t339=b63c85329f7f9b98... inventory=9aab0148c71402b9...
PASS byte decode: 86 instruction pins + 16 literal pins
PASS decode: entry ranges + stage bands + hole tile [0x20000,0xE38400) exactly
PASS container provenance: build/images/T-469-raw-stage1-t506-candidate.dat sha256=2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2
--- verify: build/images/T-469-raw-stage1-t506-candidate.dat sha256=2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2
    container sum: a=0x00000000 b=0x00000000 0x1FC=0xfaba6eda (required 0xfaba6eda)
    stage 9 (entry): recomputed=0x8e05 present=0x8e05 read@0x40000b94 [OK ]
    stage        11: recomputed=0xbde6 present=0xbde6 read@0x40000b98 [OK ]
    stage        23: recomputed=0xcd8f present=0xcd8f read@0x40000b9c [OK ]
    stage        28: recomputed=0xd350 present=0xd350 read@0x40000ba0 [OK ]
    stage        29: recomputed=0x91e9 present=0x91e9 read@0x40000ba4 [OK ]
    stage        32: recomputed=0xb757 present=0xb757 read@0x40000ba8 [OK ]
    checksum1=0x3896 checksum2=0x3b15
    diff vs stock: 9 runs / 26 bytes
    verdict: PASS
```

### 4.4 Mandatory `flash_gate.py` floor (`flash_gate.py build/images/T-469-raw-stage1-t506-candidate.dat`, exit `0`)

```
image  build/images/T-469-raw-stage1-t506-candidate.dat
sha256 2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2

PASS          container sum: 0x00000000, must be 0
PASS          protected regions: identical to stock
PASS          boot-check code: identical to stock
PASS          boot checksum, stage 9: sum 0x8e05, word at 0x40000b94 is 0x8e05
PASS          boot checksum, stage 11: sum 0xbde6, word at 0x40000b98 is 0xbde6
PASS          boot checksum, stage 23: sum 0xcd8f, word at 0x40000b9c is 0xcd8f
PASS          boot checksum, stage 28: sum 0xd350, word at 0x40000ba0 is 0xd350
PASS          boot checksum, stage 29: sum 0x91e9, word at 0x40000ba4 is 0x91e9
PASS          boot checksum, stage 32: sum 0xb757, word at 0x40000ba8 is 0xb757
PASS          memory overwritten at startup: no changes there

Not in the image: the updater must write these to the NAND header:
  +0x42 0x3896 (APP below 0x40000)
  +0x44 0x3b15 (the rest)
Not covered by this gate:
  - whether the patched code is correct
  - whether an unused-looking area is really unused while the camera runs
  - whether the updater accepts the signature and version
  - anything that depends on the hardware

VERDICT: PASS
```

### 4.5 Splicer self-test (`t506_splice_signed.py --self-test`, exit `0`)

```
PASS self-test input pins (stock/unsigned/signed-data/owner_pub)
PASS self-test genuine temp V: openssl rc=0 'Verified OK'; pure-Python exact EM match
PASS control (i): throwaway-key signature refused by openssl, pure-Python, and splicer
PASS control (ii): 1-byte-flipped V refused by openssl, pure-Python, and splicer
PASS control (iii): genuine V over 1-byte-flipped signed data refused by both methods and splicer
PASS self-test negative controls (i)-(iii) all refused
PASS self-test splice: temp signed 165795434 B, 255 changed bytes all inside V slot, diff runs=[{'start': '0x09e1d16a', 'end': '0x09e1d1f9', 'size': 143}, {'start': '0x09e1d1fa', 'end': '0x09e1d26a', 'size': 112}]
image  /var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/tmp30lrx6dh/temp-signed.dat
sha256 26bdcaf827a9458526e02220812aaee83466ea3e4da0083c343ba562a1603f21

PASS          container sum: 0x00000000, must be 0
PASS          protected regions: identical to stock
PASS          boot-check code: identical to stock
PASS          boot checksum, stage 9: sum 0x8e05, word at 0x40000b94 is 0x8e05
PASS          boot checksum, stage 11: sum 0xbde6, word at 0x40000b98 is 0xbde6
PASS          boot checksum, stage 23: sum 0xcd8f, word at 0x40000b9c is 0xcd8f
PASS          boot checksum, stage 28: sum 0xd350, word at 0x40000ba0 is 0xd350
PASS          boot checksum, stage 29: sum 0x91e9, word at 0x40000ba4 is 0x91e9
PASS          boot checksum, stage 32: sum 0xb757, word at 0x40000ba8 is 0xb757
PASS          memory overwritten at startup: no changes there

Not in the image: the updater must write these to the NAND header:
  +0x42 0x3896 (APP below 0x40000)
  +0x44 0x3b15 (the rest)
Not covered by this gate:
  - whether the patched code is correct
  - whether an unused-looking area is really unused while the camera runs
  - whether the updater accepts the signature and version
  - anything that depends on the hardware

VERDICT: PASS
PASS self-test: flash_gate exit 0 (VERDICT: PASS) on temp signed image
PASS self-test: temp dir cleaned up; zero files left in build/ or git by this run
VERDICT: PASS self-test - splicer logic proven end-to-end with a temp keypair
```

## 5. Signing blob & Phase-2 offline owner signing command

- Signed-data blob: `build/images/t506-raw-stage1-signed-data.bin`
  - Formula: `cand[0, T) || cand[T+0x100, T+0x500)` with `T = 0x09E1D16A`, total `165,795,178` B
  - SHA-256: `e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851`
  - Trailer header `[T+0x100, T+0x500)` verified byte-identical to stock.

One-line offline signing command for the owner (from repo root):

```
openssl dgst -sha256 -sign <path/to/owner_priv.pem> -out build/images/t506-V.bin build/images/t506-raw-stage1-signed-data.bin
```

After generating `build/images/t506-V.bin`, Phase 2 runs:

```
.venv/bin/python3 -B scripts/images/t506_splice_signed.py --v build/images/t506-V.bin
```

which produces `build/images/t506-raw-stage1-signed.dat` and `research/images/t506-signed-manifest.json`.

## 6. What was NOT emulated or tested

- No owner private key was handled, searched for, or used; Phase-2 signing has not occurred yet.
- No independent flash-readiness validation (`T-508`), no plan-critic review, and no live-session plan exist yet for this candidate.
- No camera, PTP, SD card, USB, boot, or updater execution of any kind was performed.
- Runtime execution of the 5 patched instructions (`RAW-1`..`RAW-5`) and `V1`/`V3` on the ARM target (register/stack/VFP/file-write behavior during a real shutter capture, or menu version display/revert gate) was **not** emulated or tested here.
- Per `flash_gate.py`'s `NOT_COVERED` list, `flash_gate.py` exit `0` is a mandatory pre-flash floor and is **not** sufficient clearance for deployment.
- **HOLD stands**: deployment requires Phase-2 signing + fresh-code independent flash-readiness validation (`T-508`) + critic-approved live session plan + owner Tier-3 go.
