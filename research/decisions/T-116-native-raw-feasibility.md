# T-116 — Native on-camera RAW photography: integrated feasibility assessment

**Date:** 2026-11-15. **Scope:** architecture and feasibility only; no firmware modification,
implementation, extraction, execution, camera interaction, activation mechanism or payload design.
This is the lead integration of T-113/T-114 after independent T-115 validation. Where reports disagree,
T-115's independently derived correction governs.

## 0. Evidence and grades

| Artifact | Role | Commit |
|---|---|---|
| `research/disassembly/T-113-raw-imaging-pipeline.md` | investigator pipeline/inventory | `66ae5dbf035de6a19b54ea8d338c6e4c0cd91f24` |
| `research/firmware-format/T-114-native-dng-feasibility.md` | investigator DNG/metadata/performance architecture | `66ae5dbf035de6a19b54ea8d338c6e4c0cd91f24` |
| `research/validation/T-115.md` | independent primary-byte and DNG-parser validation | `5c35c3870fc0e01bb7424134a20e8dfd8721473f` |
| `research/validation/T-105.md` | prior independent RAW-allocation baseline | existing Finding #47 evidence |

Primary input: `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B,
SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`.
Function index SHA-256: `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5`.
The mapping `VA = 0x40000000 + slice_offset` remains PROVISIONAL; a VA is not a physical address.
All ranges in the underlying reports are end-exclusive.

**Grades below are consequence-scoped.** Code presence is not proof that the camera executes that path in
ordinary photography. In particular, allocation, Bayer generation, data availability and file saving are
four different claims. Architecture recommendations are PROVISIONAL product judgments, not measurements.

## 1. Updated sensor-to-file imaging pipeline

```text
sensor exposure/readout
  0x400D8538 writes sensor registers incl. 0x290..0x294
        │
        ├── physical pixel production and CDSP fill ─────────────────────────────── [UNKNOWN]
        │    No held artifact proves the normal-still CDSP producer, actual W/H or packing.
        ▼
CDSP capture state {raw_ptr=[state+0xF0], W=[state+0xF8], H=[state+0xFC]}
        │  CDSP event table record [0x40D737AC] = {0x0202,0x0285,0x40193FF8,0xFFFFFFFE}
        │  record exists; the split/meaning of event words is PROVISIONAL
        ▼
0x40193FF8  CDSP raw-data handler
        │  copies cbuf state; derives bit mode; arm checks
        ├─ [bankB+0x140] != 0
        ├─ [bankB+0x148] != 0
        ├─ [global+0xC4] == 0
        └─ emission of the relevant event
        ▼  all four conditions are required; runtime state UNKNOWN
0x4016F04C  descriptor/slot dispatcher
        │  args = (sensor idx, raw_ptr, bit mode, W, H, object dimensions)
        │  descriptor includes sensor-info tail and APP-computed CFA
        │  CFA = 0x400E05C8(sensor_param,1,cfg[2]) ;
        │        sensor_param comes via 0x40106A70, with documented fallback
        │  slot = bankA[+0x148] when bankA[+0x239]!=0 else bankB[+0x148]
        ▼  BLX r5 @ 0x4016F174                                      [DIRECT indirect entry resolved]
0x4049F0C8  ViewCB_RawData
        │  {raw_ptr,W,H,CFA} → typed descriptor, stride W / 3W/2 / 2W
        │  calls 0x4051B340, 0x402CE16C, 0x405B3528 dark/defect-related consumers
        │  whether those routines correct vs only measure is UNKNOWN
        ├─ separate 0x4016B344 raw-data path can also receive ptr/W/H; exact role UNKNOWN
        └─ save requires consumer result 0 and runtime save setting nonzero
                 │
                 ▼ 0x4051F76C → 0x4051F210                       [CODE path, runtime use UNKNOWN]
             proprietary `.RAW` writer; existing code is not DNG

Separate paths:
  quick-view: event sibling 0x401927A8 → ViewCB_QuickView 0x4049EEE4
  JPEG: snapshot request 0x4016B0C4 → snapYuv2ExifJpgWrite 0x40169F14 → VFS
  RAW pool: snapBufAlloc 0x40164800 allocates nonzero RAW capacity,
  but [state+0xF0] is not statically linked to that allocation.
```

**Validated conclusion.** A conditional APP-side raw-callback and proprietary-save path exists. The
callback is not orphaned and the earlier global characterization of all RAW machinery as debug-only is
incorrect. What the camera actually supplies to that path during an ordinary final still capture remains
unknown. The boot-time A→B clone does not establish post-registration bank-B arming, and the generic
post-callback clear does not prove arming for this callback (`ViewCB_RawData` always returns zero).

## 2. Validated assessment of RAW availability during normal still photography

| Question | Assessment | Evidence / limiting edge |
|---|---|---|
| Does the product construct allocate RAW capacity? | **CONFIRMED, yes** | Nonzero constructor gate and raw-bit state independently validated by T-105. |
| Does the snapshot allocation prove the callback uses that memory? | **No; UNKNOWN** | Callback pointer comes from CDSP state; no linking static store was found. |
| Is there an APP route from a raw event into a typed raw callback? | **CONFIRMED conditional code** | T-115 independently re-derived `0x40193FF8→0x4016F04C→BLX r5`; three gates plus event are required. |
| Is CFA merely an opaque CDSP input? | **No; APP computes it** | Correct 3-argument helper established by T-115. Actual fitted phase remains runtime UNKNOWN. |
| Can supplied bytes be consumed/saved as proprietary RAW? | **CONFIRMED code capability** | Typed consumers and settings-gated `.RAW` writer; additional consumer return and setting gates; per-frame execution unproven. |
| Does ordinary final still photography fill a usable full-resolution Bayer frame? | **INCONCLUSIVE / UNKNOWN** | Dimensions, fill producer, event arming and bank-B writer are unresolved. |
| Is AE/OB/calibration-only production excluded? | **No** | The registration callers are consistent with AE/OB/calibration-only as well as a wider still path. |
| Is JPEG-only behavior definitely just a shipping product switch? | **PROVISIONAL only** | Firmware has raw mechanisms, but no end-to-end ordinary-still raw proof establishes that a single product decision is the only limitation. |

The key distinction is now **conditional processing/save machinery exists**, not **native normal-still RAW
has been demonstrated**.

## 3. Classified inventory of existing RAW functionality

| Functionality | Classification | What is established | What is not |
|---|---|---|---|
| `snapBufAlloc` raw/YUV/RGB/VLC pools | product allocation infrastructure | Nonzero RAW pool gate and bit model | Identity with the callback frame or contents |
| CDSP raw event handler, dispatcher, `ViewCB_RawData` | capture/AE/OB-related still-data code | Conditional invocation and typed data flow | Runtime normal-still liveness/full-frame use |
| Dark-cal/defect-pixel consumers | raw-processing components | Calls with descriptor; dark/DP associations from logs | Whether each mutates pixels or measures, and actual invocation |
| `0x4051F76C→0x4051F210` proprietary writer | settings-gated save capability | Direct writer reached on nonzero setting after callback prerequisites | Default setting, output use in final normal still, DNG compatibility |
| Quick-view callback and `qv_disp` | preview | Separate event and consumer | Must not be used as proof of still RAW |
| Auto-OB/LSC/WB calibration callers | factory calibration | Calibration-region RAW capture/statistics paths | Availability of per-shot production values |
| `saveRaw`, `rcaraw`, `pvraw`, `cdsppv` | diagnostic | `saveRaw` creation is `pvraw`-triggered; console registration | Production exposure/invocation; no activation investigated |
| Host RAW callbacks and preview-named CDSP APIs | generic SDK/host-facing | Classifier records and API vocabulary | Applicability to shipping still mode |

## 4. DNG metadata availability matrix

**Status labels:** PP = product code/data source exists; RP = reusable in principle; ND = new
implementation needed; UE = value/source outside held evidence or runtime. PP never implies a known
per-shot value.

| DNG requirement | Status | Assessment after T-115 |
|---|---|---|
| ImageWidth/ImageLength | PP; values runtime | Descriptor carries W/H; actual still/full-sensor dimensions UNKNOWN. |
| ActiveArea, DefaultCropOrigin/Size | PP crop/OB strings + ND mapping | Sensor-mode/crop mapping PROVISIONAL; OB inclusion and offsets UNKNOWN. Strict tag types need correct serialization. |
| CFARepeatPatternDim / CFAPattern / CFAPlaneColor | PP model + ND output | 2×2 and four phase orders exist; byte is APP-computed. Actual phase UNKNOWN. Plane-color is new constant and strict type must be honored. |
| BitsPerSample / pixel packing / strides | PP model; runtime UNKNOWN | 8/12/16 models and W/1.5W/2W strides exist. Still packing, alignment and current mode UNKNOWN. |
| Compression/PhotometricInterpretation | ND tags; uncompressed baseline | Compression 1 and CFA photometric output are new integration; no compression codec required. |
| Strip offsets/counts/rows/layout | RP VFS + ND strip writer | New buffer-to-strip layout and validated bounds needed. |
| BlackLevel and per-CFA blacks | PP auto-OB reads; values runtime | Registers `0x2A5..0x2A8` read by code. Same-frame still capture and values UNKNOWN. |
| WhiteLevel | RP derivation | 4095 and left-shifted 65520 conventions are alternatives; must match actual samples and black level. |
| AsShotNeutral / white balance | PP gain sources / UNKNOWN semantics | Pre/post-WB buffer state is UNKNOWN; guessed neutral is not acceptable product color metadata. |
| ColorMatrix1/2 | UE numeric values + ND mapping | Only field names in APP; values, normalization, direction and selection are outside held evidence. |
| CalibrationIlluminant1/2 | UE association + ND constant writing | Daylight/AWB vocabulary does not establish matrix-illuminant association. |
| LSC / optical corrections | PP correction machinery, optional UE export | Can be omitted initially, leaving shading uncorrected; DNG opcode export is new work. |
| ExposureTime, aperture, ISO, exposure bias, focal length | PP EXIF emitters | Existing EXIF vocabulary can be reused; actual per-shot population must be verified. |
| Make/Model / UniqueCameraModel / Software | PP source strings + ND DNG constants | Model strings exist; unique DNG model string is new constant. |
| Serial number | PP infrastructure, optional | Exposed by product structures; retrieval at DNG save not traced and optional. |
| Dates/resolution/orientation | PP EXIF | Existing IFD tags provide these fields. |
| Thumbnail / preview | PP JPEG/EXIF components + ND DNG integration | JPEG/interchange tags and encoder pieces exist; preview IFD layout and color metadata are new. |
| DNG version / backward version | ND constants | Version policy must match actual feature set; do not require 1.4 features initially. |

The limiting factors are per-shot semantics and values, not whether individual tags can be put into a
12-byte IFD entry.

## 5. Native on-camera DNG feasibility

### What exists and what does not

**CONFIRMED:** the APP contains TIFF/EXIF building blocks: TIFF headers and both-endian templates,
12-byte IFD entries, fixed IFD lists, rational emitters, multi-IFD structures and JPEG thumbnail tags.
T-115 corrected the helper attribution: `0x401CAFA0/0x401CAFB8` are little-endian unaligned-safe stores;
big-endian output needs the `REV`-based swap helpers `0x40162464/0x4016246C/0x40162488` family.

**CONFIRMED, bounded:** no existing DNG tag vocabulary or standalone DNG writer was found. No DNG mode or
native DNG save is established. The T-114 token/allowlist conclusion survives independent checking, but its
probe did not itself perform the claimed direct-call/word census; the conclusion rests on the combined
bounded token, allowlist and prior census evidence, with indirect/out-of-slice blind spots intact.

### Required new development

1. A file-level TIFF/DNG wrapper rather than a JPEG APP1 wrapper.
2. DNG tag values and emitters, full-resolution CFA IFD and strip layout.
3. Real per-shot raw/metadata capture and pairing with the correct frame.
4. Buffer lifetime, error handling and output scheduling.
5. Optional preview integration and optional dual-output JPEG pairing.

Uncompressed 16-bit DNG avoids a new compression codec and is the rational first architecture. Lossless
JPEG DNG requires a new codec. Deflate remains later work: detected zlib/gzip strings and a gzip-style API
do not establish a ready DNG zlib-strip implementation, and editor compatibility would need testing.

### Synthetic format evidence and its limit

The deterministic synthetic file is TIFF-consistent: T-115 independently checked every IFD/value/strip
bound, decoded all 3,072 raw samples and all thumbnail RGB triplets, and reproduced the documented
layout. ExifTool parses it; ExifTool `Validate: OK` still appears when required `ColorMatrix1` is removed,
so that output is not DNG conformance evidence.

The independent parser found four strict-type warnings: `CFAPlaneColor`, two `DefaultCrop*` tags and
`ActiveArea` do not use the expected standard types. Its synthetic CCM is also intentionally unnormalised.
The PoC therefore demonstrates a useful serialization harness, **not standards-compliant raw-editor
acceptance**. `sips` did not expose raw pixels, and no Adobe/LibRaw/darktable decoder was available locally.
Strict types must be fixed and independently checked against actual specifications before camera reuse.

## 6. RAW-only versus RAW+JPEG architectural requirements

| Requirement / consequence | Uncompressed RAW-only | Uncompressed RAW+JPEG |
|---|---|---|
| New files | One `.DNG` per shot | Paired `.DNG` and `.JPG` |
| Approximate write payload | `2P + M` | `2P + J + M` |
| Compression codec | None initially | None beyond existing JPEG encoder |
| Source buffer lifetime | Hold raw through DNG write | Hold raw through DNG write while YUV/JPEG path also completes |
| Output scheduling | One new raw save pipeline | Explicit sequential or coordinated dual-output ownership |
| Existing JPEG/film-sim artifact | Not produced unless separately rendered | Preserved by architecture |
| In-camera review | No camera DNG reader established | Existing JPEG playback retained |
| Failure policy | Avoid presenting partial DNG as valid | Define rules for either/both outputs failing and matching base names |
| Product disruption | Smaller output count, larger workflow/playback change | More bytes/scheduling, smaller user-facing disruption |
| Initial editorial judgment | Reasonable if playback and single-file output are accepted compromises | **Preferred lowest-disruption first product architecture (PROVISIONAL)** |

A DNG preview can improve external browsing but does not establish in-camera DNG playback. RAW+JPEG is not
claimed to preserve stock throughput or burst behavior; it only avoids requiring replacement of the
existing JPEG viewing and film-simulation output path.

## 7. Shooting-performance and usability trade-offs

**Measured camera performance:** none. There are no approved measurements of SD throughput, encoding time,
CPU load, buffer count/free memory, shutter lag, shot-to-shot latency, battery draw or thermal behavior.

Let `P` = pixels, `J` = JPEG bytes, `M` = DNG metadata/preview bytes and `T` = sustained effective write
throughput. For the selected uncompressed 16-bit baseline:

- RAW-only bytes: `2P + M`; RAW+JPEG bytes: `2P + J + M`.
- Idealized write time: `bytes/T`, excluding filesystem/card variability and processing.
- RAW+JPEG working-set arithmetic begins with `2P` raw + `2P` YUV + JPEG/workspace, but actual allocations
  and reuse are not fully established.

Illustrative arithmetic only: the debug-name-like dimensions `3648×3504` yield `P=12,782,592`; 16-bit raw
is 25.6 decimal MB before metadata, and adding a hypothetical 4 MB JPEG gives 29.6 MB, or about 0.99 s at
30 MB/s and 0.49 s at 60 MB/s. These dimensions, JPEG size and throughputs are not X half product facts.

| Dimension | Evidence-based expectation | Uncertainty / design requirement |
|---|---|---|
| Shutter response / shot-to-shot | Additional save work and card I/O; cannot quantify responsiveness | Measure later; do not equate ideal write time with shutter latency |
| SD wear/storage | Larger full-frame outputs than a JPEG-only design | Report file bytes per shot before enabling any future mode |
| Continuous shooting | Bounded by raw/output buffer ownership as well as throughput | Buffer count and recycle timing UNKNOWN; no burst-depth prediction is validated |
| Live view | Unknown whether a raw tap is passive or changes CDSP mode | Requires producer/mode evidence; no claim of uninterrupted live view |
| Playback | RAW+JPEG can use the JPEG route | No camera DNG parser established for RAW-only |
| Film simulations / modes | Existing processed JPEG retained in RAW+JPEG | RAW-only does not preserve that output without additional processing |
| Battery / thermal | More bytes and any second encoder imply extra work in principle | Direction/intensity and limits UNKNOWN without measurement |
| Usability | 25–35 MB-scale examples make file management material | Exact product size and acceptable shot cadence require owner priorities and later tests |

A slower first implementation is not grounds for rejection. The product target is a directly usable RAW
file, with performance improvements after the architecture is proven.

## 8. Minimum requirements for a usable on-camera RAW feature

1. **Established source frame:** demonstrate normal-capture Bayer data, ownership, stable lifetime,
   active W/H, actual CFA phase, bit depth and exact packing—not only allocation.
2. **Correct image geometry:** distinguish OB/dummy pixels from the active image and supply crop metadata.
3. **Correct radiometry and color:** black/white levels, pre/post-WB semantics and neutral, numeric CCM and
   illuminant mapping adequate for the first supported mode; LSC can initially be documented as omitted.
4. **Complete on-camera writer:** produce DNG directly to card with strict tag types, required metadata,
   valid offsets/length checks and deterministic byte counts. No mandatory desktop conversion.
5. **Validated compatibility:** correct the four PoC strict-type warnings, use a real external RAW decoder
   and mainstream editor tests, check demosaiced pixels/color—not merely TIFF parsing.
6. **Integration:** select RAW-only or RAW+JPEG, define naming/pairing, free-space behavior, error/partial
   failure policy and buffer release timing without disrupting the other output.
7. **Product controls:** a future settings gate and preview/playback behavior must be explicit; neither was
   designed or activated in this research cycle.
8. **Performance envelope:** record actual photo dimensions, DNG size, shot-to-shot and SD behavior at the
   future experiment stage. Compression is optional, not an initial prerequisite.

## 9. Three highest-value remaining questions, ranked by information gain

### 1. What writes bank-B `+0x148`, and can the raw invoker actually be armed?

Trace stores/data copies reaching objects returned by `0x4012C7D8` (indices 0..3), including block/table
copies and setters called with index ≥4. This separates an APP-resolvable arming mechanism from an external
shared-memory dependency. It is the cheapest decisive check because it controls whether the now-confirmed
indirect call can ever reach the target. Preserve bounded absences rather than declaring global absence.

### 2. Does an ordinary final still request produce the raw cbuf/event at full photographic dimensions?

Resolve the capture-state ownership/writers for `[state+0xF0..0xFC]` and emission of the event associated
with `0x40193FF8`. A normal-still request with full W/H resolves the central fork; AE/OB/calibration-only
writers support the narrower alternative. If bounded APP tracing finds no producer, the needed artifact is
specifically CDSP/ISP firmware or its documented request format, not a generic request for “more firmware.”

### 3. Which per-shot radiometric/color values describe the saved frame?

First trace whether WB is applied to the raw buffer before the callback and whether auto-OB values accompany
the same frame. Then identify numeric CCM/illuminant selection in approved resource evidence without
extracting it under current authorization. These answers determine `AsShotNeutral`, `BlackLevel` and
`ColorMatrix1`; without them a file may open while being photographically wrong. Strict-type/editor
validation should accompany the serializer implementation rather than launch another discovery sprint.

## 10. Practical assessment of the shared infrastructure

| Observation | Result |
|---|---|
| Hash gates | APP/index hashes were independently checked; `build_index.py --check` passed its sampled structural check. |
| Routine discovery | T-113 used roughly 40 attribution queries (~0.1–0.3 s each); T-114 used about 20 (~0.3 s each). Existing name/string/caller/ref queries found the seeds without rebuilding loaders or indexes. |
| Targeted evidence probes | Small unique scripts handled raw-word assertions (117 and 87 checks), with independent T-115 review finding specific coverage gaps rather than accepting counts as proof. |
| Bespoke work still required | Indirect `BLX` provenance, bank/data-flow copies and full-image store censuses required new analysis. T-113 needed five whole-image Capstone passes (~14 s each on its host). |
| Coverage limitation mattered | One relevant call fell outside indexed extents; 38.47% extent coverage and immediate-only edges prevented treating zero callers as proof. Manual whole-image negative scope remained essential. |
| DNG tooling gap | Shared firmware tools do not provide DNG/strict TIFF conformance. The independent T-115 struct/pixel parser caught four strict-type warnings that ExifTool and the writer's self-parser accepted. |
| Reusable additions | T-113/T-114 probes and T-115 `tests/t115-*` are durable evidence; no new loader, broad index or shared-tooling sprint was initiated. |
| Still missing for next step | Data-flow/block-copy tracing across runtime bank objects, indirect call provenance, indexed coverage outside 38.47%, resource-content classification and real RAW-editor validation. |

The infrastructure materially reduced seed discovery and attribution cost, but consequential data-flow
claims still required bespoke bounded analysis and independent validators.

## 11. Decision and evidence that would change it

The project has **substantially more than allocation-only evidence**: independently validated conditional
callback invocation, typed descriptor construction, APP CFA derivation, a gated proprietary RAW writer,
and reusable TIFF serialization. It does not yet have the decisive product observation—an ordinary still
produces a stable full-resolution Bayer frame with known geometry and metadata—and it lacks demonstrated
DNG strict/editor conformance.

A positive bank-arming result tied to a full-dimension normal-still CDSP request would materially raise the
assessment. Demonstrated lack of such production, a producer limited to AE/OB/calibration, or an incompatible
raw format would lower it. A usable native DNG additionally requires actual per-shot metadata and external
RAW-decoder acceptance.

**PLAUSIBLE — MATERIAL EVIDENCE GAPS**
