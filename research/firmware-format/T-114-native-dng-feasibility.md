# T-114 — Native on-camera DNG feasibility, metadata matrix and RAW shooting trade-offs

**Task:** T-114 (2026-11-15). **Scope:** read-only static analysis of the approved 2.00 APP slice;
no execution, emulation, extraction, device interaction, firmware modification, or desktop
conversion workflow. A synthetic DNG was generated and parsed; it is not camera data and does not
evidence camera capture.

**Repository state at delegation:** `c7d5d819d4bedd6bdd4c4d79601a35f80132ff4a` (clean `main`).
**Owned outputs:** this report and `scripts/firmware-format/t114_*` only. No Notion, frozen-ledger or
T-113 file was edited. Nothing was committed or pushed.

---

## 0. Inputs, hashes and address convention

| Input | Size | SHA-256 (verified this task) |
|---|---|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `research/tooling/firmware-2.00-app-index.json` | — | `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` |

The probe re-verifies both hashes on every run. Address convention inherited and **PROVISIONAL**:
`VA = 0x40000000 + slice_offset`; container offset `= 0x8FE3D20 + slice_offset`; image end
`0x40E38400`. All ranges are `[start, end)`, end-exclusive. A VA is not a physical address.

**Tools actually used:** Python 3.14.6; `scripts/analysis/xhalf.py` (hash-gated slice) and
`scripts/analysis/locate.py` (string/caller/ref queries); Capstone 5.0.7 for instruction spot-checks;
ExifTool **13.51**; macOS **26.6.2** `sips-316` (ImageIO); no Ghidra, no REA, no execution.

**Evidence levels used in this report:** CONFIRMED / PROVISIONAL / UNKNOWN / DETECTED per `AGENTS.md`.
A string match is DETECTED, not proof of use. Product presence is not runtime capability.

---

## 1. Decision summary

**A native DNG is structurally feasible; it is not an existing capability.** The 2.00 APP already
contains a real TIFF/EXIF IFD serializer (12-byte entries, tag/type/count/value, endian-aware stores,
multi-IFD chains, a JPEG thumbnail IFD) and both-endian APP1/EXIF templates. No DNG tag appears in its five IFD allowlists, and no standalone TIFF file container or raw-image
IFD was found in the bounded search. The serializer is therefore a
**reusable base**, not a DNG writer.

**Dependency:** normal-still Bayer availability remains unresolved and is owned by T-113. This report
does **not** assume raw capture exists; every architecture statement below is conditional on a usable
raw frame. The serializer and metadata work can be developed and tested without that dependency
(synthetic frames), but a camera DNG cannot be claimed until the raw frame, its buffer identity and its
per-shot metadata are established.

The hard part is not the container. It is **per-shot camera-data semantics**:

1. **Whether the raw frame is already white-balanced** before it reaches the raw buffer. DNG's
   `AsShotNeutral` is only meaningful if the raw is pre-WB. This is the single most consequential
   unresolved datum and is not the +0x148 invoker question owned by T-113.
2. **Whether the per-unit colour matrices and illuminant association can be retrieved at still
   capture** (values live in `A:\RO_RES\IQ\*`, outside this slice).
3. **The actual CFA phase and bit packing** of the still raw buffer (format model exists; producer is
   outside the APP).
4. **Per-shot black level** (auto-OB code exists and reads registers `0x2a5–0x2a8` via the CDSP API;
   still-path invocation is unproven).

**Recommended baseline (if T-113 establishes a usable raw frame):**

* **Uncompressed 16-bit DNG, Compression = 1**, one full-resolution CFA IFD0 + EXIF IFD + optional
  JPEG preview IFD1. No compression codec, no LSC opcode, one illuminant (D65) initially.
* **RAW+JPEG as the first product architecture.** It preserves the existing JPEG/playback/film-sim
  path and does not require the camera to parse DNG. RAW-only is a smaller serializer scope but
  breaks in-camera review and film-simulation JPEGs until a DNG reader and preview path exist.
* **Do not build a compressed DNG first.** Lossless-JPEG (Compression = 7) needs a new codec; Deflate
  (Compression = 8) has zlib present but a gzip wrapper and narrower editor support.

**Go/No-go prerequisites, in order:** (i) T-113 raw availability; (ii) WB pre/post-raw semantics;
(iii) per-shot metadata capture (black level, WB gains, CCM selection); (iv) DNG serializer + file
container; (v) dual-output scheduling. Items (i)–(iii) are evidence/architecture; (iv)–(v) are
bounded new code.

---

## 2. Evidence base: key functions, tags and constants

Every address below was re-read from the hash-verified slice by
`scripts/firmware-format/t114_dng_metadata_probe.py` (87 assertions, 0 failures). `slice` and
`container` offsets are given for the anchors that matter.

| Item | VA | slice offset | container offset | Length |
|---|---|---|---|---|
| EXIF APP1/TIFF header writer (`FUN_401993e8`) | `0x401993E8` | `0x1993E8` (1,676,264) | `0x917D108` (152,555,784) | 1,156 B (`0x484`) |
| `ifdZeroIFDValInit` (`FUN_401c9fec`) | `0x401C9FEC` | `0x1C9FEC` (1,875,948) | `0x91ADD0C` (152,755,468) | 704 B (`0x2C0`) |
| `ifdExifIFDValInit` (`FUN_401ca2c0`) | `0x401CA2C0` | `0x1CA2C0` (1,876,672) | `0x91ADFE0` (152,756,192) | 1,064 B (`0x428`) |
| `ifdGpsIFDValInit` (`FUN_401ca710`) | `0x401CA710` | `0x1CA710` (1,877,264) | `0x91AE430` (152,756,784) | 332 B (`0x14C`) |
| `ifdFirstIFDValInit` (thumbnail/first IFD) | `0x401CA86C` | `0x1CA86C` (1,878,124) | `0x91AE58C` (152,757,644) | 488 B (`0x1E8`) |
| `ifditopIFDValInit` (interop IFD) | `0x401CAA64` | `0x1CAA64` (1,878,884) | `0x91AE784` (152,758,404) | 220 B (`0x0DC`) |
| `ifdValueInit` (`FUN_401cab58`) | `0x401CAB58` | `0x1CAB58` (1,878,872) | `0x91AE878` (152,758,392) | 552 B (`0x228`) |
| IFD0 tag allowlist | `0x40D79648` | `0xD79648` (14,128,712) | `0x9D5D368` (165,008,232) | 22 B (11 × u16) |
| Exif IFD tag allowlist | `0x40D7965E` | `0xD7965E` (14,128,734) | `0x9D5D37E` (165,008,254) | 50 B (25 × u16) |
| GPS IFD tag allowlist | `0x40D79690` | `0xD79690` (14,128,784) | `0x9D5D3B0` (165,008,304) | 14 B (7 × u16) |
| Thumbnail/first IFD tag allowlist | `0x40D7969E` | `0xD7969E` (14,128,798) | `0x9D5D3BE` (165,008,318) | 16 B (8 × u16) |
| Interop IFD tag allowlist | `0x40D796AE` | `0xD796AE` (14,128,814) | `0x9D5D3CE` (165,008,334) | 4 B (2 × u16) |
| Big-endian APP1/EXIF template (`MM`) | `0x40D73CA4` | `0xD73CA4` (14,105,764) | `0x9D579C4` (164,985,284) | 116 B APP1 segment |
| Little-endian APP1/EXIF template (`II`) | `0x40D73D1A` | `0xD73D1A` (14,105,882) | `0x9D57A3A` (164,985,402) | 116 B APP1 segment |
| `ViewCB_RawData` typed raw callback | `0x4049F0C8` | `0x49F0C8` (4,845,768) | `0x9482DE8` (155,725,288) | 548 B (`0x224`) |
| `ClbtClacRawSnr` stride model | `0x4051E3A8` | `0x51E3A8` (5,366,696) | `0x95020C8` (156,246,216) | 3,688 B (`0xE68`) |
| Dormant `.RAW` writer | `0x4051F210` | `0x51F210` (5,370,384) | `0x9502F30` (156,249,904) | 1,280 B (`0x500`) |
| `snapBufAlloc` raw/YUV pool | `0x40164800` | `0x164800` (1,460,224) | `0x9148520` (152,339,744) | 2,460 B (`0x99C`) |
| `__sensorDoFuncSnapExpBegin` | `0x400D8538` | `0x0D8538` (886,072) | `0x90BC258` (151,765,592) | 1,312 B (`0x520`) |
| `cdspSnapRawCbProcess` / iCatTune raw flow | `0x40193FF8` | `0x193FF8` (1,654,776) | `0x9177D18` (152,534,296) | 4,932 B (`0x1344`) |
| `snapYuv2ExifJpgWrite` still writer | `0x40169F14` | `0x169F14` (1,482,516) | `0x914DC34` (152,362,036) | 4,528 B (`0x11B0`) |
| Camera model string | `0x40B929B8` | `0xB929B8` (12,134,840) | `0x9B766D8` (163,014,360) | 37 B + NUL |
| Free-space guard string | `0x40B51ABF` | `0xB51ABF` (11,868,863) | `0x9B357DF` (162,748,383) | 31 B incl. `\n` + NUL |
| `Get Auto OB` log format | `0x40B37DDE` | `0xB37DDE` (11,763,166) | `0x9B1BAFE` (162,642,686) | 50 B + NUL |

---

## 3. What already exists: TIFF/EXIF serialization capability

### 3.1 TIFF header and APP1 assembly (CONFIRMED)

`FUN_401993e8` (`0x401993E8..0x4019986C`) builds the JPEG APP1/EXIF segment:

```
0x40199438  mvn r3,#0            ; 0xFF
0x40199444  mvn r3,#0x1e         ; 0xE1  -> bytes FF E1 (APP1 marker)
0x401994AC  movw r3,#0x4949      ; 'II'
0x401994B0  strh r3,[r7,#0xa]    ; TIFF byte order field
0x401994B4  mov r3,#0x2a         ; TIFF magic 42
0x401994B8  strh r3,[r7,#0xc]
0x401994BC  mov r3,#8
0x401994C0  str r3,[r7,#0xe]     ; IFD0 offset = 8
0x401994C8  movw r3,#0x4d4d      ; 'MM' branch
0x401994D0  mov r3,#0x2a00       ; big-endian 42
0x401994DC  bl 0x40162464        ; byte-swap helper
```

The APP1 templates in rodata are byte-exact: `FF E1 00 74 "Exif\0\0"` followed by `MM 00 2A 00 00 00 08`
at `0x40D73CA4`/`0x40D73CAE`, and the little-endian variant `FF E1 00 74 "Exif\0\0" II 2A 00 08 00 00 00`
at `0x40D73D1A`/`0x40D73D24`. Both carry a four-entry IFD0 (`0x011A` XResolution, `0x011B` YResolution,
`0x0128` ResolutionUnit, `0x8769` ExifIFDPointer) and an Exif IFD with `0xA002`/`0xA003` pixel dimensions.

**Interpretation:** the firmware already knows how to write a TIFF header, an IFD, a value offset and a
next-IFD terminator in either byte order. The DNG file header is the same 8-byte TIFF header without the
APP1 wrapper. This is the strongest reusable fact in the task.

### 3.2 IFD entry writer (CONFIRMED)

`ifdValueInit` (`0x401CAB58`) walks a fixed u16 tag list and, for each tag, copies the tag into a 12-byte
entry and dispatches to the per-IFD value emitter:

```
0x401CAC04  ldrh r3,[r5,r8]      ; next tag from the allowlist
0x401CAC0C  strh r3,[r6]         ; entry+0 = tag
0x401CAC10  bl 0x401CA2C0        ; ifdExifIFDValInit(entry, info)
```

The per-IFD emitters write `entry+2 = type`, `entry+4 = count`, `entry+8 = value or offset`:

```
0x401CA440  mov r3,#5            ; type 5 = RATIONAL
0x401CA444  strh r3,[r4,#2]      ; entry+2 = type
0x401CA448  mov r3,#1
0x401CA44C  str r3,[r4,#4]       ; entry+4 = count
0x401CA450  ldr r3,[pc,#0x290]
0x401CA454  str r2,[r4,#8]       ; entry+8 = value / offset
```

The tag itself is copied by `ifdValueInit` before dispatch (`0x401CAC0C strh r3,[r6]`), so the full
12-byte TIFF entry is `tag, type, count, value/offset`.

and honour the selected byte order through two small helpers:

```
0x401CAFA0  tst r0,#1            ; 16-bit store: byte-swaps when unaligned/BE
0x401CAFA4  strbne r1,[r0]
0x401CAFAC  strheq r1,[r0]
0x401CAFB8  tst r0,#3            ; 32-bit store: byte-swaps when unaligned/BE
0x401CAFBC  streq r1,[r0]
```

This is a TIFF IFD serializer, but its **tag vocabulary is a fixed allowlist** and its output is wrapped
in an APP1 segment. DNG tags are not in the vocabulary.

### 3.3 Exact tag allowlists (CONFIRMED, rodata)

| IFD | Tag list VA | Entries (hex) | Covers |
|---|---|---|---|
| IFD0 | `0x40D79648` | `010E 010F 0110 0112 011A 011B 0128 0132 0213 8769 8825` | ImageDescription, Make, Model, Orientation, X/YResolution, ResolutionUnit, DateTime, YCbCrPositioning, ExifIFD, GPS |
| Exif IFD | `0x40D7965E` | `829A 829D 8822 8827 9000 9003 9004 9101 9102 9204 9205 9207 9208 9209 920A 927C 9286 A000 A001 A002 A003 A004 A005 A300 A301` | ExposureTime, FNumber, ExposureProgram, ISO, ExifVersion, DateTimeOriginal/Digitized, ComponentsConfiguration, CompressedBitsPerPixel, ExposureBias, MaxAperture, MeteringMode, LightSource, Flash, FocalLength, MakerNote, UserComment, FlashpixVersion, ColorSpace, PixelX/YDimension, RelatedSoundFile, InteropIFD, FileSource, SceneType |
| GPS IFD | `0x40D79690` | `0000 0005 000C 000E 0010 0017 0019` | GPSVersionID and selected Ref/ASCII fields |
| Thumbnail/first IFD | `0x40D7969E` | `0103 0112 011A 011B 0128 0201 0202 0213` | Compression, Orientation, X/YResolution, ResolutionUnit, **JPEGInterchangeFormat**, **JPEGInterchangeFormatLength**, YCbCrPositioning |
| Interop IFD | `0x40D796AE` | `0001 0002` | InteroperabilityIndex, InteroperabilityVersion |

**Implication for DNG:** dimensions, orientation, resolution, date/time, make/model, exposure, ISO,
aperture, focal length and a JPEG thumbnail slot are already serialized for JPEG/EXIF. The DNG-only
fields (`DNGVersion`, `UniqueCameraModel`, `CFAPattern`, `BlackLevel`, `WhiteLevel`, `ActiveArea`,
`ColorMatrix1`, `AsShotNeutral`, `CalibrationIlluminant1`, `DefaultCrop*`) are absent from both the code
and the string census, and the five u16 tag allowlists contain no DNG tag number (50706 = `0xC612` and
above); the only high tags present are `0x8769`/`0x8825` (EXIF/GPS pointers).

### 3.4 Thumbnail / preview capability (CONFIRMED pieces)

The thumbnail IFD allowlist contains `0x0201`/`0x0202` (JPEGInterchangeFormat/Length), and
`ifdFirstIFDValInit` writes the second IFD. The JPEG encoder exists (`0x4016D110`, baseline DQT copy;
runtime codec pointer `[0x40F8203C]`, T-027). So a **JPEG thumbnail in a TIFF IFD** is a pattern the
firmware already implements for EXIF. Embedding an equivalent preview IFD in a DNG file is new
integration (offsets/ordering), not a new image format.

### 3.5 Capability summary

| Capability | Status | Evidence | Reuse for DNG |
|---|---|---|---|
| TIFF header (`II`/`MM`, magic 42, IFD0 offset) | **product-present** | `0x401994A0–0x401994E4`; templates `0x40D73CA4`/`0x40D73D1A` | Direct, minus APP1 wrapper |
| 12-byte IFD entry (tag/type/count/value) | **product-present** | `0x401CAC04–0x401CAC10`, `0x401CA444–0x401CA454` | Direct |
| Endian-aware 16/32-bit value stores | **product-present** | `0x401CAFA0`, `0x401CAFB8` | Direct |
| Multi-IFD chain / next-IFD pointer | **product-present** | IFD0→Exif/GPS; first/thumbnail; interop | Direct |
| Rational / SRATIONAL arrays | **product-present** | template X/Y rationals; `0x401CAFA0`; rational helpers | Direct for CCM/AsShotNeutral |
| JPEG thumbnail IFD | **product-present** | tags `0x0201`/`0x0202`; `ifdFirstIFDValInit` | Adapt to DNG preview |
| Standalone TIFF file (no JPEG APP1) | **new-development** | no such writer found | Small wrapper around existing header/IFD code |
| DNG tag vocabulary and per-tag emitters | **new-development** | no DNG token/tag found | Bounded table + value cases |
| Full-resolution CFA strip writer | **new-development** | existing writer is JPEG/EXIF only | Raw buffer → strip; VFS write exists |
| Lossless JPEG (DNG Compression 7) | **new-development** | no `lossless`/`SOF3` marker; codec slot target UNKNOWN | New codec |
| Deflate (DNG Compression 8) | **product-present zlib**, integration **new** | `MW_GZip_CompressData2File` `0x40C07498`; `deflate 1.3.1` `0x40C10969`; gzip wrapper, not raw zlib stream | Optional later |
| Free-space check / FAT write | **product-present** | `Free space not enough %u %u %u` `0x40B51ABF`; FAT/exFAT free-cluster routines | Direct |
| DCF file naming | **product-present** | `ICAT0001.JPG` `0x40B09A7C`; DCF strings | Extend for `.DNG` and pairing |

---

## 4. DNG metadata availability matrix

**Category legend.** **PP** = product-present (datum or producing code exists in the approved APP);
**RP** = reusable-in-principle (capability exists but needs adaptation); **ND** = new development (no
product code; must be written); **UE** = unavailable / outside evidence (value is in IQ resources,
calibration data, CDSP firmware, sensor documentation, or measurement not in approved artifacts).

**Grade legend.** CONFIRMED = instruction/rodata evidence; PROVISIONAL = code path exists but still-path
use or semantics unproven; UNKNOWN = not established; DETECTED = string/field name only. In this matrix,
CONFIRMED on an EXIF tag row means the **emitter/datum exists**, not that the per-shot value is already
proven to be populated; the gap column states the remaining value-source question.

| # | DNG field (tag) | Requirement | Product evidence | Category | Grade | Gap / next check |
|---|---|---|---|---|---|---|
| 1 | TIFF header, byte order, IFD0 offset | required (file) | APP1/EXIF builder `0x401993E8`; `II`/`MM` templates | **RP** | CONFIRMED | File-level wrapper (no `FF E1`/`Exif\0\0`) is new but small |
| 2 | IFD0 / IFD1 / EXIF IFD chain | required | 12-byte entry writer, next-IFD chain, thumbnail IFD | **RP** | CONFIRMED | Add a full-resolution raw IFD0 (existing IFD0 is metadata) |
| 3 | ImageWidth / ImageLength (256/257) | required | Raw descriptor `[r5]`/`[r5+4]` `0x4049F128/12C`; still writer `[obj+0xa8/ac]` `0x4016B050/54` | **PP** | CONFIRMED (code) | Runtime W/H still UNKNOWN; resolution not in artifacts |
| 4 | ActiveArea (50829) | required for cropped/OB frames | crop/OB metadata: `bayerCrop0Offset/Size` `0x40B02DFA`; `AUTOOB REGION 0/1` `0x40AF2C08`; `snap BAYER_CROP_0` `0x40B07675` | **PP values / ND mapping** | PROVISIONAL | Need the exact sensor-mode record and whether W/H includes OB rows |
| 5 | DefaultCropOrigin/Size (50719/50720) | required/recommended | same crop metadata; still output dimensions | **PP values / ND mapping** | PROVISIONAL | Decide whether crop = full raw frame or active area |
| 6 | CFARepeatPatternDim (33421), CFAPattern (33422) | required for CFA | `ViewCB_RawData` `0x4049F0C8`: `desc+0x13 & 0x7f` → jump table `0x4049F174` (GR/RG/BG/GB) | **PP format model** | CONFIRMED (model) / UNKNOWN (actual) | Producer is outside the APP; actual fitted phase is a camera-data assumption |
| 7 | CFAPlaneColor (50710) | required for CFA | none (constant) | **ND** | — | Trivial `[0,1,2]` |
| 8 | BitsPerSample (258), Compression (259), PhotometricInterpretation (262) | required | raw bit model 8/12/16: `SP5K_CAPTURE_RAW_FMT_*` `0x40BC7B0F/2A/46`; setter `0x401702F0` (`[obj+0x1f0]`); constructor default 4 | **PP model / ND tags** | CONFIRMED (model) | Actual still bit mode is runtime; default 4 = 16-bit |
| 9 | StripOffsets/RowsPerStrip/StripByteCounts/PlanarConfiguration (273/278/279/284) | required | VFS open/write/close `0x4001019C/0x40010330/0x40010294`; buffer arithmetic 2 B/px `0x4016B084` | **RP** | CONFIRMED (code) | New strip layout/offset computation for CFA data |
| 10 | BlackLevelRepeatDim (50713), BlackLevel (50714) | required for CFA | Auto-OB register reads `0x402CDEB8–0x402CDEE8` (regs `0x2A5–0x2A8` via CDSP API `0x40119418`); log `Get Auto OB %d %d %d %d` `0x40B37DDE`; `cap auto ob … [r,gr,b,gb]` `0x40B0737F` | **PP** | PROVISIONAL | Still-path invocation unproven; values are runtime registers |
| 11 | WhiteLevel (50717) | required | bit mode (12-bit ⇒ 4095; `.RAW` writer `<<4` ⇒ 65520) `0x4051F510`; strings `RAW_12BIT` `0x40B52961`, `Raw 16 bit mode` `0x40B7327D` | **RP** | CONFIRMED (derivation) | Choose 4095 (right-aligned) or 65520 (left-aligned) consistently with BlackLevel |
| 12 | AsShotNeutral (50728) | required | Sensor `Use WB Global Gain` `0x40AF5C9D` at `0x400D866C`, regs `0x290–0x294`; `wb 12bit remap` `0x40B10208`; `Wb Gain` IQ field `0x40B568E5`; `pre wb gain set` `0x40B535EF` (pvraw/debug region) | **PP values / UNKNOWN semantics** | PROVISIONAL | **Decision-critical:** is raw pre- or post-WB? See §5 A1 |
| 13 | ColorMatrix1/2 (50721/50722) | required (1) | IQ field names `color matrix0` `0x40B039D2`, `color matrix1` `0x40B03A01`, `Color matrix` `0x40B5694A`, `Color matrix2` `0x40B5696C` | **UE values / ND mapping** | DETECTED (names) | Values in `A:\RO_RES\IQ\*`, outside slice; matrix direction/normalisation unknown |
| 14 | CalibrationIlluminant1/2 (50778/50779) | required (1) | AWB modes/daylight strings (`Set ITEM_DAYLIGHT_AWB`, `0x40BC61A5`; `Daylight WB Calib` `0x40C00E7D`) | **UE / ND** | PROVISIONAL | No illuminant enum mapping; need IQ record association |
| 15 | CameraCalibration1/2 (50723/50724) | optional | calibration paths (`Clbt_*`, `A:\RO_RES\COLDDATA.BIN`) | **UE** | UNKNOWN | Not needed for a first valid DNG |
| 16 | LSC / OpcodeList2 (51022) | optional | `LSCIQ.BIN` `0x40B19578`; `BOOTLSC.BIN`; `cdsp_lsc.c` `0x40AFBB4D`; `lsc hdr size` | **PP correction / ND opcode export** | PROVISIONAL | Omit initially; vignetting remains in third-party converters |
| 17 | OpcodeList1/3 (51008/51009) | optional | none found | **UE** | — | Not needed |
| 18 | NoiseProfile (51041), BaselineNoise/Sharpness (50731/50732) | optional | none found | **UE** | — | Requires characterisation |
| 19 | BaselineExposure (50730), DefaultScale (50718) | optional/recommended | none (trivial constants) | **ND** | — | Set 0 and 1,1 initially |
| 20 | ExposureTime/FNumber/ISO/ExposureBias/FocalLength (33434/33437/34855/37380/37386) | optional EXIF | Exif IFD allowlist `0x40D7965E` | **PP** | CONFIRMED | Copy existing EXIF IFD |
| 21 | DateTime/DateTimeOriginal (306/36867) | required/recommended | IFD0/Exif allowlists | **PP** | CONFIRMED | Direct |
| 22 | Make/Model (271/272) | recommended | `FUJIFILM DIGITAL CAMERA FINEPIX X-HF1` `0x40B929B8`; `FUJIFILM-X-HF1` `0x40BB7305` | **PP** | CONFIRMED | Direct |
| 23 | UniqueCameraModel (50708) | required | model string above; stable per-model string not yet defined | **RP / ND** | PROVISIONAL | New constant, e.g. `FUJIFILM X-HF1` |
| 24 | CameraSerialNumber (50735) | optional | `SIDC_SERIALNUMBER` `0x40B0D9C3`; `pDscSerialNum->SerialNumber` `0x40BB807D` | **PP infrastructure** | PROVISIONAL | Retrieval at still save unproven |
| 25 | Software (305) | recommended | EXIF allowlist; firmware version string exists | **PP** | CONFIRMED | Include version |
| 26 | Orientation (274) | required | IFD0 allowlist `0x0112`; `EXIF_GetOrientation` `0x40BFD668` | **PP** | CONFIRMED | Direct |
| 27 | Thumbnail/preview IFD1 | recommended | JPEG encoder `0x4016D110`; thumbnail tags `0x0201/0x0202`; `PB_LoadThumbnail`/`PB_PlayThumbnail` | **PP pieces / ND DNG integration** | CONFIRMED (pieces) | Generate a small JPEG and embed; or uncompressed RGB preview |
| 28 | PreviewColorSpace (50970) | recommended | none (constant) | **ND** | — | sRGB = 2 |
| 29 | DNGVersion/DNGBackwardVersion (50706/50707) | required | none | **ND** | — | Constants |
| 30 | MakerNote/DNGPrivateData (37500/50740) | optional | MakerNote writer family (`HceCreateMakerNote`, `APP_Add3AInfoToMakerNote`) | **PP but risky** | PROVISIONAL | Omit initially; copying MakerNote into DNG is not required |
| 31 | XResolution/YResolution/ResolutionUnit (282/283/296) | required/recommended | IFD0 allowlist; template rationals | **PP** | CONFIRMED | Direct |
| 32 | DCF filename / directory | product | `ICAT0001.JPG` `0x40B09A7C`; DCF numbering strings | **PP** | CONFIRMED (code) | Add `.DNG`, pairing rule |
| 33 | Free-space guard | product | `Free space not enough %u %u %u` `0x40B51ABF`; FAT/exFAT free-cluster routines | **PP** | CONFIRMED | Check before capture, not after |

**Matrix result:** most rows are **product-present** or **reusable-in-principle**; the
new-development rows are concentrated in the DNG file/IFD plumbing and tag vocabulary, and the
unavailable/outside-evidence values are the IQ resources, calibration data and runtime sensor state.
The serializer primitives are not the blocker. The blockers are the values and semantics in rows 6, 10, 12, 13, 14 and the file/IFD plumbing
in rows 1, 2, 8, 9, 27.

---

## 5. Unresolved camera-data assumptions (the real feasibility barriers)

These are deliberately separated from serializer work. Each is a falsifiable question, not a
speculative optimisation.

### A1. Is the raw frame pre- or post-white-balance? (decision-critical)

**Why it matters.** DNG's `AsShotNeutral` is the camera neutral in the raw domain. If the sensor/CDSP
has already multiplied R/G/B channels by WB gains before the raw buffer is handed to the raw callback,
then the correct `AsShotNeutral` is `(1,1,1)` and the `ColorMatrix` must absorb the WB; if the raw is
pre-WB, `AsShotNeutral` should carry the inverse gains. Getting this wrong produces systematically
wrong colour in every converter.

**Evidence.** `__sensorDoFuncSnapExpBegin` (`0x400D8538`) writes sensor registers `0x290–0x294` and logs
`Use WB Global Gain[0x%x]` (`0x40AF5C9D`, ref at `0x400D866C`); the same function has a unity branch
(`0x291–0x294 = 0x100`). A separate `wb 12bit remap` path exists in `cdspSnapRawCbProcess`
(`0x40193FF8`, log ref `0x40194A68`), and `wb 8bit remap` strings exist. The `pre wb gain set` string
(`0x40B535EF`) is referenced in the pvraw/debug region, not the still path. These are consistent with
WB being applied somewhere between sensor readout and YUV, but the **buffer identity is not established**.

**Falsifiable test.** Trace the `wb 12bit remap` loop and the sensor `0x290–0x294` gain values to the
pointer handed to the raw callback (or to the raw pool). PASS = a data-flow showing WB multiplication
into that buffer, or a documented absence (WB only in the YUV/tuning path). FAIL = WB applied only
after the raw buffer is copied. This is a bounded static trace (~10 functions), not the +0x148 invoker
trace owned by T-113.

### A2. Actual CFA phase of the fitted sensor at still capture

**Why it matters.** `CFAPattern` must match the top-left 2×2 of the raw frame. The firmware models four
orders (GR/RG/BG/GB) and logs the selector, but the producer of `desc+0x13` is outside the APP
(T-105 §3.2). A wrong phase swaps R/B or shifts the green grid; converters may still open the file but
colour/demosaic is wrong.

**Falsifiable test.** Once raw is available, correlate the `ViewCB_RawData` log (`Raw FP:` /
`Raw … FC:%d`) with a known-colour target, or find the CDSP descriptor producer that writes `+0x13`.
No new APP-only evidence is expected.

### A3. Bit depth and packing of the still raw buffer

**Why it matters.** Uncompressed DNG is simplest with 16-bit samples. If the still buffer is packed
12-bit (stride `3W/2`), a new unpack pass is required; if it is 16-bit (stride `2W`), the DNG can be
written almost directly. The firmware models 8/12/16-bit (`0x4051E460–0x4051E4F4`), the constructor
defaults `rawBit = 4` (16-bit) (`0x4012C370`), and the `.RAW` writer expands 12→16 with `lsl #4`
(`0x4051F510`). Per-mode setters can still choose 2 (12-bit) (`0x405D3660`/`0x405D76C0`).

**Falsifiable test.** Read the per-sensor `[obj+0x1f0]` after mode selection, or the raw pool size
formula, in the actual still mode. PASS = 16-bit (2 B/px) or a documented 12-bit packed layout with
stride. The packing order (MIPI vs left-aligned) remains UNKNOWN.

### A4. Per-shot black level and OB regions

**Why it matters.** DNG `BlackLevel` is per CFA plane and can be scene/exposure dependent. The firmware
reads four OB values from registers `0x2A5–0x2A8` via the CDSP register API and logs `[r,gr,b,gb]`; whether this runs in the still
path and whether the values correspond to the same frame is UNKNOWN.

**Falsifiable test.** Find a still-path caller of the auto-OB read sequence (`0x402CDE98–0x402CDF10`) or
show the values are stored in the frame descriptor. PASS = per-frame four-channel OB captured with the
raw; FAIL = only calibration/preview path. If unavailable, a fixed per-unit black level from calibration
is a fallback (quality, not validity).

### A5. Colour matrices and illuminant association

**Why it matters.** DNG requires `ColorMatrix1` + `CalibrationIlluminant1`. The APP has dual matrix field
names (`color matrix0/1`, `Color matrix2`) but no numeric matrices; values live in `A:\RO_RES\IQ\*`.
The matrix's direction (XYZ→camera vs camera→sRGB), normalisation and illuminant association are not
established by the names alone.

**Falsifiable test.** A read-only IQ resource classifier (T-104 #4) that identifies the matrix record and
its illuminant tag; PASS = a documented 3×3 array plus illuminant, reproducible from the resource. Do
not infer the matrix convention from a field name.

### A6. Active area, OB rows/columns and default crop

**Why it matters.** The raw frame may include optical-black or dummy pixels. DNG `ActiveArea` and
`DefaultCrop*` must exclude them, or the image is shifted/vignetted. The APP has `bayerCrop0Offset/Size`,
`AUTOOB REGION 0/1`, `Fine Crop`, and `snap BAYER_CROP_0` strings, but the exact relation between the
raw frame W/H and the active area is UNKNOWN.

**Falsifiable test.** Decode the sensor-mode record (`0x40AF2D00 + 0x14*idx`) and the crop fields; PASS =
explicit x/y offset and size for the still mode. If only crop-for-YUV exists, the raw frame may already
be the active area; that must be demonstrated, not assumed.

### A7. Product resolution and mode

**Why it matters.** All file-size/latency arithmetic needs W×H. The APP contains debug filename templates
`D:\IMG3648x3504.raw` and `D:\RAW\IMG2048X1536.raw`, but T-103 correctly warns these are illustrative,
not the product resolution. The still writer reads `[obj+0xa8]×[obj+0xac]` at runtime.

**Falsifiable test.** Locate the still-mode record that populates `[obj+0xa8/ac]`; or read it from a
raw/debug dump. Until then, this report uses **formulas plus clearly labelled illustrative numbers**, not
a claimed product resolution.

### A8. LSC and optics

**Why it matters.** Without LSC, third-party converters show vignetting and colour shading; DNG can
carry it as `OpcodeList2` (GainMap) or as a private profile. LSC data and the `cdsp_lsc.c` application
exist (`LSCIQ.BIN`, `BOOTLSC.BIN`), but exporting it as a DNG opcode is new development and requires
knowing the gain-map geometry and normalisation.

**Falsifiable test.** Classify `LSCIQ.BIN` in place (metadata only) and decode its header; PASS = a
gain map with dimensions/resolution matching the raw frame. Defer if the first DNG is acceptable with
vignetting.

### A9. Preview generation

**Why it matters.** A DNG without a preview still opens in most converters, but thumbnails/browsing are
poor and some workflows reject it. The camera already has a baseline JPEG encoder and a thumbnail IFD
writer, so the pieces exist; the integration (encode a small RGB/YUV image, embed it in IFD1, fix
offsets) is new.

**Falsifiable test.** Generate a 16×12 or 160×120 JPEG from the existing encoder and embed it in the
synthetic DNG; PASS = exiftool and a desktop viewer show the preview. This is a desktop-side test, not a
camera-capture claim.

---

## 6. Uncompressed vs compressed DNG

### 6.1 Complexity and compatibility

| Option | Bytes/pixel | Codec / new code | Editor compatibility (assumption unless stated) | Risk |
|---|---|---|---|---|
| **Uncompressed 16-bit (Compression = 1)** | 2.0 | None; TIFF strip writer only | Widest: Adobe ACR/Lightroom, Camera Raw, LibRaw/dcraw, darktable, RawTherapee, Apple ImageIO (recent) | **Lowest**; largest files |
| Packed 12-bit uncompressed | 1.5 | Bit packing/unpacking; non-standard for uncompressed DNG | Poor/undefined; avoid | High |
| Lossless JPEG (Compression = 7) | ~0.5–0.7× (assumption; scene-dependent) | New SOF3 encoder, predictor + Huffman tables | Broad: Adobe, LibRaw, darktable, RawTherapee | Medium; new codec and validation |
| Deflate (Compression = 8) | ~0.5–0.7× (assumption) | zlib is present (`deflate 1.3.1`), but the visible API is a **gzip** wrapper; DNG needs a raw zlib stream per strip | DNG 1.4-aware readers only; older tools may reject | Medium–high for first release |
| Uncompressed 12-bit in 16-bit container | 2.0 | None (values right-aligned) | Same as uncompressed 16-bit | Low; same size as 16-bit |

**Recommendation:** start with **Compression = 1, BitsPerSample = 16**. It removes the codec from the
critical path, matches the existing 2 B/px buffer arithmetic, and is the most portable. If the raw buffer
is 12-bit, either right-align to 0–4095 with `WhiteLevel = 4095`, or keep the existing left-aligned
`<<4` convention with `BlackLevel`/`WhiteLevel` scaled by 16. Do not silently mix the two.

**Version policy.** The PoC declares DNG 1.4.0.0 because it uses `PreviewColorSpace` (and
`DefaultScale`). For the widest legacy support with no 1.4-only features, declare **DNG 1.1.0.0** and
omit the 1.4-only tags; this is a one-line policy choice, not a format constraint. Use 1.4 only when a
1.4 feature (e.g. Deflate) is actually emitted.

### 6.2 Compatibility evidence actually obtained

* ExifTool **13.51** parses every tag of the synthetic uncompressed DNG and reports
  `[ExifTool] Validate : OK`.
* **Negative control:** removing `ColorMatrix1` (a DNG-required tag) still yields
  `[ExifTool] Validate : OK`. Therefore ExifTool's `Validate` is **not a DNG conformance validator**;
  it checks TIFF/EXIF structure, not DNG required-tag completeness. Our own parser catches the omission.
* macOS `sips-316` (ImageIO) reports `format: tiff` but `pixelWidth: <nil>` / `pixelHeight: <nil>` for
  the synthetic DNG and did not convert it to PNG. The embedded IFD1 thumbnail, extracted as TIFF,
  **does** decode (`sips` reports 16×12). This is evidence that desktop raw-DNG acceptance must be
  tested per editor; it is not evidence that a camera DNG would fail.
* No `dcraw`, `rawpy`, `tifffile`, Lightroom or darktable was available locally, so **no raw-pixel
  decode of the PoC was demonstrated**. Do not read the exiftool `OK` as editor acceptance.

---

## 7. RAW-only vs RAW+JPEG architecture

### 7.1 Pipeline placement

```
sensor exposure/readout                      raw frame (DRAM)                  DNG serializer            VFS
0x400D8538 __sensorDoFuncSnapExpBegin  -->   snapBufAlloc raw pool        -->  IFD0 (CFA) + EXIF IFD  -->  open/write/close
  regs 0x290..0x294 (WB global gain)         0x40164800, rawBit 4 (16-bit)     + optional IFD1 preview    0x4001019C/330/294
        |                                          |                                                      ^
        |                                          +--> ViewCB_RawData 0x4049F0C8 (typed descriptor) ----+
        |                                          |
        +--> CDSP Raw->YUV --> YUV buffer --> snapYuv2ExifJpgWrite 0x40169F14 --> JPEG + EXIF APP1 --> VFS
```

The two output branches share the capture event but not the same buffer. The existing write path is
**single-buffer** (`0x40F82094+0xC4/+0xC8`) and task/semaphore serialised (T-103 §7). A dual output needs
explicit ownership: pin the raw buffer until the DNG write completes, or write the DNG first and reuse
the JPEG buffer afterwards.

### 7.2 Option comparison

| Option | Files/shot | Write bytes/shot (formula) | Buffer needs | Shot-to-shot | Burst | In-camera playback | Film-sim JPEG | Complexity | Main risk |
|---|---|---|---|---|---|---|---|---|---|
| **JPEG-only (existing)** | 1 `.JPG` | `J + metadata` | YUV 2 B/px + JPEG buffer | Baseline | Baseline | Yes | Yes | None | None |
| **RAW-only uncompressed DNG** | 1 `.DNG` | `2P + metadata + preview` | Raw 2 B/px + preview buffer | + raw write | Likely 1 (single output buffer) | **No** (no DNG parser shown) | **No** | Medium | Playback/film-sim loss; DNG serializer new |
| **RAW-only compressed DNG (future)** | 1 `.DNG` | `~1.0–1.4P + metadata` (assumption) | Raw + codec workspace | + codec + write | Likely 1 | No | No | High | New codec; CPU/thermal unknown |
| **RAW+JPEG** | 1 `.DNG` + 1 `.JPG` | `2P + J + metadata` | Raw 2 B/px + YUV 2 B/px + JPEG buffer | + raw write (can overlap JPEG encode) | Limited by raw buffer count | **Yes** (JPEG) | **Yes** | Medium–high | Buffer contention; dual-write ordering |

`P` = pixels, `J` = JPEG bytes. These are formulas, not measurements.

### 7.3 Minimum feature requirements

**RAW-only DNG**

1. A filled raw frame and its buffer identity (T-113 prerequisite).
2. Per-shot metadata capture: W/H, CFA, bit mode, black level, WB/neutral, CCM/illuminant, exposure.
3. DNG serializer: file header, IFD0 (CFA), EXIF IFD, strip offsets/counts, DNG tags.
4. Preview/thumbnail IFD (recommended; otherwise external browsing is poor).
5. File naming/extension and DCF directory; free-space check before capture.
6. Error handling: a DNG failure must not destroy the capture; write-length check exists.
7. A UI/setting gate (not designed here).
8. In-camera playback: **not available** unless a DNG reader/preview path is added. This is the largest
   product gap of RAW-only.

**RAW+JPEG adds**

9. Two output buffers or a documented sequential reuse of the single write buffer.
10. Completion ordering: JPEG and DNG must both see a stable source; raw must not be recycled before the
    DNG write completes.
11. Filename pairing (same base, `.JPG` + `.DNG`) and a rule for partial failure.
12. A buffer/throughput budget; burst depth is limited by the number of raw buffers.

**Compressed RAW adds** a codec and its workspace; not required for the first release.

The baseline new code is bounded: a DNG tag table plus per-tag value emitters, a file-level wrapper
around the existing IFD writer, per-shot metadata plumbing, optional preview embedding, and dual-output
scheduling. None of it requires a new codec, and the serializer can be developed and regression-tested
entirely offline against synthetic frames before any camera integration.

### 7.4 Recommendation

**RAW+JPEG is the lower-risk first product architecture.** It preserves the existing JPEG, playback and
film-simulation behaviour exactly, and the DNG is a second artifact for external use. RAW-only is a
smaller serializer scope but requires new in-camera DNG handling and removes film-sim JPEGs, which is a
larger product change than the container work. If a single file is preferred, a **DNG with an embedded
JPEG preview** is the fallback, but camera playback of DNG remains unproven. The serializer itself can
be built and validated on the desktop first (the synthetic PoC is the seed of that harness), which
removes format risk before the camera-side metadata and buffer work begins.

---

## 8. Performance, storage and power: facts vs formulas

### 8.1 Observed facts (no measurement of the camera)

* Raw pool allocation is non-zero in the product constructor: `[obj+0x1e8]=1`, `[obj+0x1f0]=4`
  (`0x4012C3CC`, `0x4012C370`); callers do not zero the gate (T-105).
* The still writer uses a **2 B/px** working buffer (`0x4016B050/54/84`) and a single shared output buffer
  (`0x40F82094+0xC4/+0xC8`).
* The raw pool, YUV pool, RGB and VLC buffers coexist per sensor (`snapBufAlloc` strings
  `0x40B08DED/32/59`); `saveRaw` init allocates `W*H*2` per sensor but is `pvraw`-debug-only (T-105).
* VFS `open/write/close` with a returned-length check exists (`0x4001019C/0x40010330/0x40010294`).
* A free-space guard string and FAT/exFAT free-cluster routines exist (`0x40B51ABF`; `FAT_GetFreeClus...`).
* No measured SD throughput, CPU time, thermal limit, battery draw, DRAM free size, or buffer count is in
  the approved artifacts.
* Hardware notes (FCC photographs) describe DDR3L-1866 and **1 GiB aggregate if both devices are
  present** — a hardware observation, not a firmware memory map or a measured free-memory figure.

### 8.2 Formulas

Let `P` = active pixels, `J` = JPEG bytes, `M` = metadata/preview bytes, `T` = sustained write
throughput.

* Uncompressed 16-bit DNG: `S_raw = 2P + M`.
* Uncompressed 12-bit in 16-bit container: same `2P + M` (values right-aligned).
* Packed 12-bit: `S_raw = 1.5P + M` (not recommended).
* RAW+JPEG: `S_total = 2P + J + M`.
* Write time: `t_write = S_total / T` (ideal; ignores filesystem overhead and card variability).
* Buffer lower bound for RAW+JPEG: `2P` raw + `2P` YUV + JPEG workspace.
* Burst depth (qualitative): `min(number of raw buffers, number of output buffers)`; the current write
  path is single-buffer, so depth is likely 1 unless the pool allocates more.

### 8.3 Illustrative arithmetic (not product claims)

The only resolution-like constants in the APP are debug filename templates (`3648x3504`, `2048x1536`);
T-103 explicitly says they are illustrative. The table below is **arithmetic only**.

| Hypothetical P | 16-bit raw | 12-bit packed | + JPEG (~4 MB) | Write at 30 MB/s | Write at 60 MB/s |
|---|---|---|---|---|---|
| 12.8 MP (debug template) | 25.6 MB | 19.2 MB | 29.6 MB | 0.99 s | 0.49 s |
| 17 MP (hypothetical) | 34.0 MB | 25.5 MB | 38.0 MB | 1.27 s | 0.63 s |

Do not quote these as X half performance. The product W/H, SD throughput and JPEG size are UNKNOWN.

### 8.4 Burst, latency, live view, battery, thermal

| Dimension | What can be said | Status |
|---|---|---|
| Shot-to-shot | Adds at least the DNG write time; can overlap with JPEG encode if the pipeline has a second buffer | Formula; no measurement |
| Burst | Limited by raw buffer count and single output buffer; likely 1 until a ring/second buffer exists | UNKNOWN; architecture inference |
| Live view | Unaffected if the raw tap is a copy; possibly disrupted if CDSP must switch to raw output mode | UNKNOWN (CDSP firmware) |
| Playback | JPEG preserved in RAW+JPEG; DNG not parsed by the camera in RAW-only | Code/format inference |
| Film simulation | JPEG-only rendering; RAW+JPEG keeps it; RAW-only loses it unless a JPEG is also written | Product logic |
| Battery | Energy scales with bytes written and encode work; no measurement | UNKNOWN |
| Thermal | No measurement; larger writes and a second encode increase sustained load | UNKNOWN |

---

## 9. Synthetic DNG PoC (format proof only)

### 9.1 What was built

`scripts/firmware-format/t114_synth_dng.py` writes a deterministic **uncompressed 16-bit CFA DNG 1.4**
with synthetic data:

* 64×48 RGGB, 16-bit little-endian, `Compression = 1`, `PhotometricInterpretation = 32803`.
* IFD0 with dimensions, CFA, black level 512 ×4, white level 4095, ActiveArea, DefaultCropSize,
  AsShotNeutral (1,1,1), ColorMatrix1 (9 SRATIONAL), CalibrationIlluminant1 = D65, DNGVersion 1.4.0.0,
  UniqueCameraModel, CameraSerialNumber, Make/Model, Software, DateTime.
* EXIF IFD with ExposureTime, FNumber, ISO, DateTimeOriginal, PixelX/YDimension.
* IFD1 with a 16×12 uncompressed RGB8 thumbnail (`PreviewColorSpace = sRGB`).
* A self-parser that re-reads the file independently of the writer and checks tags, counts, offsets,
  strip sizes, IFD order and the IFD chain.

**Determinism:** two builds are byte-identical.

### 9.2 Actual output

```
python3 scripts/firmware-format/t114_synth_dng.py --self-test
PASS deterministic: two builds are byte-identical
PASS self-parse: 7856 bytes, SHA-256 5065b154b2d63eed6032669555eab1c7a6714fb414e04e800325e8e803f71722
wrote .../build/t114/t114-synthetic.dng
  layout: TIFF header 0..8, IFD0 8, EXIF IFD 470, IFD1 560, raw strip 1136+6144, thumb strip 7280+576
```

| Range | Offset | Length | Content |
|---|---|---|---|
| TIFF header | `0x0000` (0) | 8 B | `II`, 42, IFD0 = 8 |
| IFD0 | `0x0008` (8) | 462 B (`0x1CE`) | 38 entries + next-IFD pointer |
| EXIF IFD | `0x01D6` (470) | 90 B | 7 entries + terminator |
| IFD1 | `0x0230` (560) | 198 B (`0xC6`) | 16 entries + terminator |
| Value pool | `0x02F6` (758) | 378 B | ASCII/rational/CCM payloads |
| Raw strip | `0x0470` (1,136) | 6,144 B | 64×48 × 16-bit |
| Thumbnail strip | `0x1C70` (7,280) | 576 B | 16×12 × RGB8 |
| **File** | 0 | **7,856 B** | SHA-256 `5065b154…f71722` |

### 9.3 Independent parser / compatibility evidence actually obtained

* **ExifTool 13.51** parses the file and reports:
  `DNG Version 1.4.0.0`, `CFA Pattern [Red,Green][Green,Blue]`, `Black Level 512 512 512 512`,
  `White Level 4095`, `Active Area 0 0 48 64`, `Default Crop Size 64 48`, `As Shot Neutral 1 1 1`,
  `Color Matrix 1 …`, `Calibration Illuminant 1 D65`.
* **ExifTool `-validate`**: `OK`. **Negative control:** deleting `ColorMatrix1` still yields `OK`, so
  this is not a DNG conformance check.
* **macOS ImageIO (`sips-316`)**: `format: tiff`, but `pixelWidth <nil>` / `pixelHeight <nil>`; no PNG
  conversion. The extracted IFD1 thumbnail decodes as a 16×12 TIFF. No raw-pixel decode was demonstrated.
* No Adobe/LibRaw/darktable/rawpy was available locally. **Editor acceptance is therefore an assumption,
  not a result.**

### 9.4 What the PoC proves and does not prove

**Proves:** a DNG 1.4 file with the metadata a camera would have to supply can be serialized by a small
writer, and its byte layout (offsets, counts, strips, IFD chain) is internally consistent.

**Does not prove:** that the camera can produce these values; that the synthetic CFA/black/white/CCM
values are meaningful; that any specific editor opens it; or that a camera-captured DNG would be
accepted. The PoC is a format harness, not a camera result.

---

## 10. Claims and grades

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T114-1** | Inputs match the recorded hashes/sizes | PASS | CONFIRMED |
| **T114-2** | The APP contains a TIFF IFD serializer (12-byte entries; tag/type/count/value; endian-aware stores; multi-IFD chain) used for EXIF | PASS | CONFIRMED (instructions + rodata) |
| **T114-3** | The APP carries both-endian APP1/EXIF templates and a thumbnail IFD with `JPEGInterchangeFormat/Length` | PASS | CONFIRMED |
| **T114-4** | No DNG tag name, DNG tag number in the five IFD allowlists, or standalone TIFF/DNG file writer was found in the APP | PASS (bounded) | CONFIRMED (bounded negative: string census + tag allowlists + direct-BL/word census; indirect/out-of-slice not excluded) |
| **T114-5** | Dimensions, CFA format model, bit mode, auto-OB black level, WB gains, CCM field names, model/serial, exposure EXIF and thumbnail capability are present to the degrees in §4 | PASS (matrix) | CONFIRMED (code/names) / PROVISIONAL (values/semantics) |
| **T114-6** | The existing APP can emit a DNG without new serializer code | **FAIL** | CONFIRMED (no DNG tag/writer); the viable path is new tag dispatch + file wrapper |
| **T114-7** | A structurally complete uncompressed DNG can be written with existing primitives + bounded new code | PASS (PoC) | CONFIRMED (self-parser + ExifTool), but synthetic only |
| **T114-8** | Uncompressed DNG needs no new codec; Lossless JPEG needs a new codec; Deflate has zlib but a gzip wrapper | PASS | CONFIRMED (markers) / PROVISIONAL (integration effort) |
| **T114-9** | ExifTool `Validate = OK` proves DNG conformance | **FAIL** | CONFIRMED by negative control (missing ColorMatrix1 still OK) |
| **T114-10** | A locally available desktop decoder accepts the synthetic DNG's raw pixels | **INCONCLUSIVE** | `sips` did not expose DNG pixels; no raw decoder available |
| **T114-11** | RAW+JPEG is lower product risk than RAW-only because it preserves JPEG playback/film simulation | PASS (architecture judgement) | PROVISIONAL |
| **T114-12** | Camera SD throughput, CPU, thermal, battery and buffer count can be stated | **FAIL** | UNKNOWN; no measurement in artifacts |
| **T114-13** | The raw frame's WB state (pre/post) is established | **INCONCLUSIVE** | UNKNOWN; decision-critical (A1) |
| **T114-14** | Actual CFA phase, bit packing and per-shot black-level retrieval in the still path are established | **INCONCLUSIVE** | Format model CONFIRMED; runtime producer/values UNKNOWN |

---

## 11. Tooling efficiency

| Step | Command | Observed cost | Output |
|---|---|---|---|
| Hash gate + string/caller discovery | `python3 scripts/analysis/locate.py locate …` | ~0.3 s/query | ~20 targeted queries |
| Evidence probe | `python3 scripts/firmware-format/t114_dng_metadata_probe.py` | <1 s | 87 assertions, 0 failures |
| Synthetic DNG | `python3 scripts/firmware-format/t114_synth_dng.py --self-test` | <0.1 s | 7,856 B, deterministic |
| ExifTool parse | `exiftool -validate -warning -a -G1 …` | <0.2 s | tags + `Validate: OK` |
| macOS parse | `sips -g pixelWidth -g pixelHeight …` | <0.2 s | `format: tiff`, nil dimensions |
| Thumbnail decode | `exiftool -b -ThumbnailTIFF … \| sips …` | <0.2 s | 16×12 TIFF |

No new index was built, no Ghidra/REA session was needed, and no extraction occurred. The existing
`locate`/`xhalf` tools answered every discovery question; the only bespoke code is the bounded probe and
the PoC writer.

---

## 12. Single best next experiment

**Question.** Is per-channel white balance applied to the raw frame buffer before it reaches the raw
descriptor/callback, or only in the CDSP/YUV/tuning path?

**Why it ranks first.** It decides whether `AsShotNeutral` can be a real per-shot value or must be
`(1,1,1)` with WB folded into the colour matrix. Every DNG colour decision depends on it, and it is not
the +0x148 invoker trace owned by T-113.

**Bounded scope (≤10 functions, offline static).**

* `__sensorDoFuncSnapExpBegin` `0x400D8538` — WB global gain path `0x400D8600–0x400D8704`, registers
  `0x290–0x294`, log `Use WB Global Gain` `0x400D866C`.
* `cdspSnapRawCbProcess` `0x40193FF8` — `wb 12bit remap` loop around `0x40194A68`, and any write to the
  raw buffer it receives.
* The producer/consumer of the raw callback descriptor: `ViewCB_RawData` `0x4049F0C8`, `0x402CDF5C`
  (`Raw … FC:%d`), and the buffer pointer passed in.
* The two `snapBufAlloc` callers `0x4012C5FC`/`0x40166EFC` only to identify the raw buffer instance.
* **Out of scope:** the `+0x148` invoker (T-113), CDSP firmware, any execution/device interaction.

**PASS:** a data-flow (or a documented absence) showing whether the pointer handed to the raw path is
pre- or post-WB, with the buffer identity and the exact gain application site. **FAIL:** WB is applied
only after the raw copy (then `AsShotNeutral` is valid). **INCONCLUSIVE:** only indirect registration
with no resolvable buffer identity; then the CDSP firmware/IQ resource becomes the dependency.

**Budget:** one bounded trace; no new tooling. This is the smallest experiment that unblocks the DNG
colour model.

---

## 13. Reproduction and handoff

### 13.1 Commands

```bash
cd /Users/yiweigao/Code/scratch/xhalf-research

# Evidence probe (hash-gated, read-only)
python3 scripts/firmware-format/t114_dng_metadata_probe.py

# Synthetic DNG (deterministic, writes only under build/t114/)
python3 scripts/firmware-format/t114_synth_dng.py --self-test

# Independent parser evidence
exiftool -validate -warning -a -G1 build/t114/t114-synthetic.dng
exiftool -DNGVersion -CFAPattern -BlackLevel -WhiteLevel -ActiveArea \
         -DefaultCropSize -AsShotNeutral -ColorMatrix1 -CalibrationIlluminant1 \
         build/t114/t114-synthetic.dng

# Negative control: required DNG tag omitted, ExifTool still says OK
python3 scripts/firmware-format/t114_synth_dng.py --omit ColorMatrix1 --allow-invalid \
  --out build/t114/t114-synthetic-noccm.dng
exiftool -validate -warning -a -G1 build/t114/t114-synthetic-noccm.dng

# macOS ImageIO evidence
sips -g pixelWidth -g pixelHeight -g format build/t114/t114-synthetic.dng
exiftool -b -ThumbnailTIFF build/t114/t114-synthetic.dng > build/t114/t114-thumb.tif
sips -g pixelWidth -g pixelHeight -g format build/t114/t114-thumb.tif
```

### 13.2 Artifacts

| Artifact | SHA-256 | Notes |
|---|---|---|
| `scripts/firmware-format/t114_dng_metadata_probe.py` | `92dd4116ff18d61d0df8a8a8fd6b537fe79ea1664d1c25976a959c68d60c42de` | 87 assertions, exit 0 |
| `scripts/firmware-format/t114_synth_dng.py` | `402b5586c8c361450fd1fb0037459f78ed92f70a849a5385ed49ea9d43edda0e` | deterministic writer + self-parser |
| `build/t114/t114-synthetic.dng` | `5065b154b2d63eed6032669555eab1c7a6714fb414e04e800325e8e803f71722` | 7,856 B; **not committed** (build output) |
| `build/t114/t114-synthetic-noccm.dng` | generated negative control | not committed |
| `build/t114/probe.txt` | probe transcript | not committed |

### 13.3 What T-115 should validate independently

1. Re-derive the TIFF IFD entry layout and endian helpers from the raw words at `0x401CAC04–0x401CAC10`,
   `0x401CA444–0x401CA454`, `0x401CAFA0`, `0x401CAFB8`; confirm they are IFD entries, not unrelated
   structs.
2. Re-read the five tag allowlists at `0x40D79648/5E/90/9E/AE` and confirm the DNG-token absence is a
   census result, not a load failure.
3. Confirm the claim that the APP1 templates are byte-exact at `0x40D73CA4` and `0x40D73D1A`, including
   the `FF E1 00 74 "Exif\0\0"` wrapper.
4. Independently parse the synthetic DNG with a different tool (LibRaw/dcraw if available) and record
   whether raw pixels decode; do not treat ExifTool `Validate` as conformance.
5. Check the WB experiment's scope and buffer identity; do not accept a string-only answer.
6. Confirm no original firmware, extracted component or device state was modified; the only new files
   are this report, the two scripts and untracked `build/t114/` outputs.

### 13.4 Handoff summary for the lead

> **T-114.** Native DNG is structurally feasible but not present. The 2.00 APP contains a real TIFF/EXIF
> IFD serializer (12-byte entries, endian-aware value stores, multi-IFD chains, thumbnail
> `JPEGInterchangeFormat` tags) and both-endian APP1 templates, but **no DNG tag in its IFD allowlists,
> no DNG token, and no standalone TIFF/DNG writer was found**. The feasible baseline is **uncompressed 16-bit DNG 1.4** (Compression = 1) with one
> CFA IFD0 + EXIF IFD + optional preview, and **RAW+JPEG** as the lowest-risk product architecture.
> Metadata is mostly available: dimensions and bit mode (code), CFA format model, auto-OB black-level
> registers `0x2A5–0x2A8`, WB gains, CCM field names, model/serial, exposure EXIF and thumbnail IFD.
> The blockers are semantic, not structural: whether raw is pre- or post-WB (decision-critical), actual
> CFA phase/packing, per-shot black-level retrieval, and CCM/illuminant values in `A:\RO_RES\IQ\*`
> (outside the slice). No compression is required initially; Lossless JPEG is new code, Deflate has zlib
> but a gzip wrapper and narrower support. A synthetic uncompressed DNG (7,856 B,
> `5065b154…f71722`) parses with ExifTool 13.51 but ExifTool `Validate = OK` is **not** DNG conformance
> (negative control: missing `ColorMatrix1` still OK); macOS `sips` did not expose raw pixels. No SD/CPU/
> thermal measurement exists. **Best next experiment:** trace whether WB gains are applied to the raw
> buffer before the raw callback (bounded, ≤10 functions, not T-113's +0x148 invoker), which decides
> whether `AsShotNeutral` is meaningful.

---

*End of T-114 report. No findings are promoted here; Notion integration and grading are the lead's.*
