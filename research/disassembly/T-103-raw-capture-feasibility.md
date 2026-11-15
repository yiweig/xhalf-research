# T-103 — RAW capture feasibility assessment (X half 2.00 main app)

**Task:** T-103 (2026-11-14). **Scope:** read-only static analysis of the already-extracted 2.00
main app. No execution, emulation, device interaction, extraction, or modification. The updater was
read only for a string-level contrast. No REA/Ghidra snapshot was produced; the Ghidra project was
created in a temporary directory.

**Inputs (hash re-verified by `scripts/disassembly/t103_verify.py`, exit 0):**

| File | Size | SHA-256 |
|---|---|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 B | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |

`VA = 0x40000000 + f` (PROVISIONAL strong link/virtual base, inherited); `orig = 0x8FE3D20 + f`;
image end `0x40E38400`. Physical load address remains UNKNOWN. All names below are provisional
unless they are the image's own log strings.

**Tools actually used**

* Ghidra **12.1.4** headless, `raw-binary`, `ARM:LE:32:v7`, base `0x40000000`, `-noanalysis`, then
  flow-following disassembly + `createFunction` + `DecompInterface` for the functions quoted here
  (script `scripts/disassembly/t103_decomp.java`). The native `mac_arm_64` decompiler binary
  shipped in the 12.1.4 build tree was copied into a temporary install; no repo/Downloads file was
  modified. A whole-image auto-analysis was started but did not complete in this session; **no
  whole-image procedure count is claimed**, and function boundaries below are either Ghidra-created
  (quoted as `body=[a,b)`) or the stated heuristic.
* Python 3 + Capstone 5.0.7 for the mechanical verification (`t103_lib.py`, `t103_scan.py`,
  `t103_census.py`, `t103_verify.py`).
* REA MCP was **not available** in this session (`GHIDRA_INSTALL_DIR` unset → provider
  `not_configured`); this is recorded as a tool limitation, not worked around by inventing results.

---

## 1. Claims

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T103-1** | Inputs match the recorded hashes/sizes | **PASS** | CONFIRMED |
| **T103-2** | The still writer copies/converts its source descriptor into a **2-byte-per-pixel** working buffer sized at `[obj+0xa8]×[obj+0xac]` and produces the JPEG file (`snapYuv2ExifJpgWrite`) | **PASS** (instructions) | CONFIRMED for buffer arithmetic; PROVISIONAL for "YUV 4:2:2" as the exact layout |
| **T103-3** | A Bayer/raw frame with explicit bit mode (8/12/16) and CFA first-pixel order exists in the firmware's frame descriptors, before the CDSP raw→YUV conversion | **PASS** (code) | CONFIRMED (code/format model); runtime selection UNKNOWN |
| **T103-4** | The shipped image contains a **complete dormant RAW capture/save toolchain**: snapshot buffer allocation with `rawBit`, `.RAW` writer with OB statistics and 12→16-bit expansion, per-sensor `saveRaw` tasks, iCatTune raw flow, and registered debug commands (`rcaraw`, `pvraw`) | **PASS** (presence) | CONFIRMED (presence/registration); call-graph reachability graded per item in §4 |
| **T103-5** | `View_RegisterVideoRAWCB` (`0x404A28D4`) is present but **uncalled and unreferenced** in this image | **PASS** (bounded) | CONFIRMED (bounded: BL + aligned-word scan) |
| **T103-6** | `snapBufRawAlloc` (`0x40167190`) is present but **uncalled and unreferenced** | **PASS** (bounded) | CONFIRMED (bounded) |
| **T103-7** | `snapBufAlloc` (`0x40164800`) allocates **raw buffers per sensor** alongside YUV/RGB/VLC buffers | **PASS** (code + strings) | CONFIRMED (code path); per-capture sizes are runtime values (UNKNOWN) |
| **T103-8** | The `saveRaw` task engine is **created at init** by `0x401C8F4C` (task entries `0x401C4310`/`0x401C5F0C`/`0x401C4020` passed to task-create `0x4000C420`) | **PASS** (instructions) | CONFIRMED |
| **T103-9** | The generic save dispatcher `0x4053E898` writes a buffer **directly** (open/write/close, no encode) when the descriptor tag at `+0x18` is `0x401` | **PASS** (instructions) | CONFIRMED (code path); no caller shown to supply tag `0x401` (UNKNOWN) |
| **T103-10** | RAW capture is **not** barred by demonstrated hardware: the sensor is a Bayer source, the CDSP is configurable for raw output, and the same binary carries raw buffers/writers | **PASS** (as an inference) | PROVISIONAL-HIGH; no end-to-end runtime proof |
| **T103-11** | A DNG is fully representable from metadata present in firmware (dimensions, CFA, black level, WB gains, colour matrices, EXIF) **without** new calibration | **FAIL (incomplete)** | Missing: DNG/TIFF-IFD raw writer, per-unit black-level/LSC/CCM retrieval at still capture, packed-raw layout spec |
| **T103-12** | `jpgEncode` (`0x4016D110`) is reachable by direct call | **FAIL (bounded)** | zero BL/BLX callers; only a stored address at `0x40D733A8` (consistent with T-027) |
| **T103-13** | `ViewCB_RawData` is registered into the capture-sequence object (field `+0x148`) by `0x404A5D34` (`CaptureSequenceCB`) and two other wrappers | **PASS** (instructions) | CONFIRMED (registration); slot consumer/invocation UNKNOWN |

No UI, burst or "RAW works on the camera" claim is made. Code presence, table registration and
instruction-level format handling are **not** runtime capability.

---

## 2. Method and instrument scope

**Executable status.** The APP slice is the already-validated ARM/ThreadX application (T-015/T-018/
T-024 lineage; confirmed items 17–22), not a new candidate region, so no architecture search was
repeated here. All code findings below are in A32 little-endian; the provisional link base
`0x40000000` is inherited and every quoted address is `0x40000000 + file_offset`.

1. **Hash gate**, string sweep (all printable runs ≥ 4–5 bytes), and a mechanical A32 literal-load
   xref: every word is tested for `ldr Rt,[pc,#imm]` (bits 27..16 = `0x59F`) and `add Rd,pc,#imm`
   (`0x28F`); the literal **value** is compared to the target VA. This avoids the earlier
   one-dereference mistake and found the known control (`0x4015FD74 → 0x40B072BE`).
2. **Direct-call census**: every 4-byte-aligned word is tested for BL (`0x0B......`) and BLX-imm
   (`0xFA......`); targets are recomputed as `site+8+(signext(imm24)<<2)`. Aligned-word occurrences
   of a code address are reported separately as **data references**, never as calls.
3. **Targeted decompilation** of 40+ functions with flow-following disassembly and one level of
   direct callees; every quoted instruction was re-read from the raw bytes.
4. **Negative controls** in `t103_verify.py` (see §9) include a YUV-422-vs-16-bit-raw ambiguity
   test, a BSS check, a DNG-token check that rejects letter runs inside binary data, and an
   updater-`rawC` contrast.

**Blind spots, stated once and applied throughout:** indirect calls, message/state-table dispatch,
runtime-registered function pointers, computed addresses not built from an aligned literal,
non-A32 instruction modes, other firmware components (CDSP firmware, updater beyond the string
contrast, Linux/squashfs), and all runtime values in BSS. "No caller/ref in this image" below always
means exactly that bounded search.

---

## 3. Pipeline stage map (sensor → file)

The still path is a task chain, not a straight-line function sequence. The only *directly proven*
edges are inside the output half; the capture half is table/task dispatched (consistent with the
validated ThreadX architecture).

```
sensor exposure/readout            RAW frame in DRAM                 CDSP (Raw→YUV)              app YUV frame                JPEG encode            VFS write
0x400D8538 __sensorDoFuncSnapExpBegin  snapBufAlloc 0x40164800       CDSP_BK 0x40191958      request 0x4016B0C4          jpgEncode 0x4016D110   open 0x4001019C
   writes sensor regs 0x290..0x294     raw + yuv + rgb + vlc         yuvCbInit 0x401A27DC     writer 0x40169F14           (runtime core         write 0x40010330
   via 0x40119200 / cmdport            per-sensor buffers            YUV_CB 0x401A4384         alloc 2 B/px, scale, encode  [0x40F8203C])         close 0x40010294
        │                                   │                              │                         │                          ▲
        └── raw bit mode 8/12/16 ───────────┘                     descriptor source-id     descriptor w/h from                │
            CFA phase in frame descriptor                         distinguishes RAW/YUV     [obj+0xa8/+0xac]                  │
```

### 3.1 Stage A — sensor readout (Bayer)

* `0x400D8538`, Ghidra body `[0x400D8538,0x400D8A58)` (1,312 B), carries the image's own string
  `0x40AF3003 "__sensorDoFuncSnapExpBegin"`. It:
  * reads a mode selector via `FUN_4010C024` (`0x400D8594` region), selects a per-mode record at
    `base + 0x14*idx` (record fields at `+0x38/+0x3c/+0x40/+0x44/+0x48`),
  * writes registers `0x290,0x291,0x292,0x293,0x294` through `0x40119200(0, reg, value)`
    (`0x400D86B8–0x400D8704`), bracketed by `0x4011954C`/`0x40119668` (register-hold style),
  * chooses pre-gain vs WB global gain and calls `0x400DAC38`.
* The selected record base is `0x40AF2D00 + 0x14*idx`; the pointer field read at `+0x3c` yields
  mode descriptors (`0x40D6CD8C`, `0x40D6CDD8`, `0x40D6CE24`, …) whose blobs at `0x40AF49BC` /
  `0x40AF4ABC` contain `1458×3900` and `1456×3300`-shaped timing pairs and PLL-like words
  (`0x0E401560`, `0x0C061560`). **Interpretation of these numbers is not asserted**; they are
  recorded as a sensor-mode table with per-mode register sequences.
* Related, all without direct BL callers (task/table entries): `0x400D7D20` (readout sequence,
  `sensorDoFuncSnapReadout*` strings), `0x400D83A0` (`sonyimx283_SensorRegCtrl` string),
  `0x400D93EC` (`sensor_cmdport_exp_write` string).
* **Data format at this stage:** analog/raw Bayer; the firmware models the digital form as an
  explicit raw bit mode (below). Bit depth actually used by the fitted sensor is **UNKNOWN**.
* Grades: register-write behaviour CONFIRMED (instructions); sensor semantics PROVISIONAL; fitted
  sensor identity remains PROVISIONAL (IMX283 string only).

### 3.2 Stage B — raw frame in DRAM (the Bayer digital stage shown)

Two independent code paths agree on the raw frame model.

**(a) Raw-frame callback `0x4049F0C8`** (`ViewCB_RawData`, body `[0x4049F0C8,0x4049F2EC)`, 476 B),
after zeroing a 28-byte stack descriptor (`0x4049F124` memset `0x1c`) and logging
`"#S#ViewCB_RawData#N#"` (`0x4049F100`):

```
0x4049F128  ldr r3,[r5,#0x0]                    ; width  = desc[0]
0x4049F12C  ldr r2,[r5,#0x4]                    ; height = desc[1]
0x4049F130  cmp r4,#0x0
0x4049F134  str r6,[sp,#0x10]                   ; buffer
0x4049F138  str r3,[sp,#0x4]                    ; descriptor+0 = width
0x4049F13C  str r2,[sp,#0x8]                    ; descriptor+4 = height
0x4049F140  beq 0x4049F15C                      ; bit-mode 0 -> stride = width
0x4049F144  cmp r4,#0x4
0x4049F148  mov r2,r3,lsl #0x1                  ; 2*width
0x4049F14C  streq r2,[sp,#0xc]                  ; bit-mode 4 -> stride = 2*width
0x4049F150  beq 0x4049F160
0x4049F154  add r3,r2,r3                        ; 2*width + width
0x4049F158  mov r3,r3,lsr #0x1                  ; -> 3*width/2
0x4049F15C  str r3,[sp,#0xc]
0x4049F160  ldrb r3,[r5,#0x13] ; and #0x7f
0x4049F168  cmp r3,#3 ; ldrls pc,[pc,r3,lsl #2] ; table 0x4049F174
```

CFA jump table `0x4049F174 = {0x4049F184, 0x4049F194, 0x4049F19C, 0x4049F1AC}`:

| selector | log string | order code (descriptor word 4, at `+0x10`) | CFA reading |
|---|---|---|---|
| 0 | `0x40BAD6FD "Raw FP:SENSOR_FIRST_PIXEL_GR!"` | 4 (`0x4049F184 mov r3,#4`) | first pixel Gr → GRBG |
| 1 | `0x40BAD71C "Raw FP:SENSOR_FIRST_PIXEL_RG!"` | 0 (no store; stack was zeroed) | RGGB |
| 2 | `0x4049F19C "…BG!"` | 5 (`mov r3,#5`) | BGGR |
| 3 | `0x4049F1AC "…GB!"` | 1 (`mov r3,#1`) | GBRG |

The callback then calls `0x4051B340(&descriptor,&u16)`, `0x402CE16C(param_2,param_3,param_4,0)`,
`0x405B3528(&descriptor,param_3,&u16)` and logs `"RAW S"`/`"RAW E"`. It contains no copy to a file;
it hands a **typed raw descriptor** {width, height, stride, CFA order, buffer, bit mode} onward.

**Registration (new in this task).** The callback is not orphaned. Three wrappers load its address
and pass it to the generic field setter:

```
0x404A5D34  CaptureSequenceCB  (log ">>CaptureSequenceCB - uiCaptureIndex=%d")
0x404A5D74  subs r2,r0,#0
0x404A5D78  ldrne r2,[pc,#0xc]      ; r2 = 0x4049F0C8 when r0 != 0 (else r2 = 0)
0x404A5D7C  movne r0,#0 ; movne r1,#1 ; moveq r1,#1
0x404A5D88  b 0x40185858            ; veneer: b 0x401AD970
0x401AD9FC  str r4,[r0,#0x148]     ; object 0, field 1 = callback slot
```

The same registration appears in `0x404A5EAC` (also clearing/setting other slots from the table at
`0x404A5FD8`) and in `0x4060F61C`, which sits next to the snapshot-register writes
(`0x4060F644` writes registers `0x295/0x296/0x2a9`). So the raw callback is **registered in capture
sequence/snapshot code**; whether the object-0 consumer loads and invokes `+0x148` is not resolved
here (`0x401AD970` is the same generic setter family as the `+0x17C` slot in T-026).

**(b) Raw stride statistics `0x4051E3A8`** (`ClbtClacRawSnr`, body `[0x4051E3A8,0x4051F210)`,
3,352 B) reads the same fields from `r4 = {u32 width, u32 height, u32 bytes_per_line, u32 buf,…}`:

* `0x4051E460 ldr r3,[r4,#8]` vs `0x4051E464 ldr r2,[r4,#0]`; `0x4051E468 cmp r3,r2` →
  `"SP5K_CAPTURE_RAW_FMT_8_BIT"` (`0x40BC7B0F`);
* `0x4051E4A8 mov r1,r2,lsl #1`; `cmp r3,r1` → `"…16_BIT"` (`0x40BC7B2A`);
* `0x4051E4F0 add r2,r1,r2`; `0x4051E4F4 cmp r3,r2,lsr #1` → `"…12_BIT"` (`0x40BC7B46`);
* otherwise `"ERROR RAW FMT!!"`. It allocates `height*bytes_per_line + bytes_per_line`, accumulates
  four Bayer-phase sums/counts and prints `uwAvg[0/1][0/1]`.

So the firmware's raw model is **8-bit (stride=W), 12-bit (stride=3W/2), 16-bit (stride=2W)**,
with a 2×2 phase split. A separate 10-bit→16-bit converter exists only as a debug command string
(`raw10Toraw16`, §5), and a `"Raw 6 bit compress mode"` string exists in test code; **neither is
shown to be the capture format**.

**(c) Snapshot buffer pool `0x40164800`** (body `[0x40164800,0x4016519C)`, 2,460 B) allocates per
sensor raw, YUV, RGB and VLC buffers, creates tasks named `rawBuf%d_%d` (`0x40B08F28`), and logs:

* `0x40B08DED "snap raw[%d] size %d %d, rawBit %d, #%d"`
* `0x40B08E32 "snap raw buf size %d, yuv %d, total %d"`
* `0x40B08E59 "Snap Buffer used=%d bytes(rgb %d, yuv %d), num %d %d, addr 0x%x, rawBit %d, vlc %d"`

`snapBufAlloc` has two direct callers (`0x4012C5FC`, `0x40166EFC`). `snapBufRawAlloc`
(`0x40167190`, body `[0x40167190,0x401671F4)`) is the dedicated raw allocator and has **no caller
and no stored address**.

**Stage B grade:** raw buffers and typed raw descriptors are CONFIRMED as code/format; whether a
given product capture actually allocates a non-zero raw size is a runtime value in BSS (UNKNOWN).
The presence of `rawBit` in the same allocator and log line as the YUV buffers is strong evidence
the pool is sized for both.

### 3.3 Stage C — CDSP Raw→YUV

The image classifies CDSP output buffers (`0x40641754`, `0x4064193C`), with descriptor stride
`0x54` (`0x15` words) and these fields: `[0]` source id, `[1]`, `[4]` buffer address, `[0xb]`
format id, `[0xc]` flags. The classifier's own strings:

| source id (signed) | log | meaning |
|---|---|---|
| `-0x7FFFFFFF` | `0x40C1273D "This data is from SENSOR_0's RAW"` | raw frame |
| `-0x7FFFFFFE` | `0x40C12760 "…SENSOR_1's RAW"` | raw frame |
| `-0x7FFFFFF0` | `0x40C12783 "…SENSOR_0's 2nd RAW"` | raw frame |
| `-0x7FFFFFE0` | `0x40C127AA "…SENSOR_1's 2nd RAW"` | raw frame |
| `1` / `2` | `0x40C12809/0x40C12841 "This pbuf is from pv cdsp DoRaw to yuv SENSOR_0_YUV_0/1"` | converted YUV |
| other positive | `0x40C12879 "This pbuf is YUV data"` | YUV |
| fmt not in {1,2,0x300,0x303} | `0x40C127ED "This sensor is Raw sensor"` / `0x40C127D1 "This sensor is YUV sensor"` | sensor class |

It copies `width*height*2` bytes (length expression `[scale+8]*[scale+4]*2` in the source of
`0x40641754`) into a buffer and signals an event; the module's own strings call this the "host RAW
flow". The conversion itself runs in the CDSP task `CDSP_BK`
(`0x40191958`, `cdsp_action.c`), fed by `yuvCbInit` (`0x401A27DC`, 8-byte veneer to `0x401A2814`)
and the `YUV_CB` task (`0x401A4384`).

**Stage C grade:** the RAW/YUV source-id model and the "pv cdsp DoRaw to yuv" naming are CONFIRMED
as code/strings; which id a *still* capture uses is UNKNOWN (the strings say "pv", i.e. preview).
The conversion is on the CDSP, not in the ARM app; its firmware is not in this image.

### 3.4 Stage D — app YUV frame → JPEG writer

* `0x4016B0C4` (body `[0x4016B0C4,0x4016B280)`, 444 B) calls `0x40169F14` at `0x4016B1DC`
  (T-026, re-verified).
* `0x40169F14` (`snapYuv2ExifJpgWrite`, body `[0x40169F14,0x4016B0C4)`, 4,452 B):
  * In the normal allocation path (`param_5 & 2 == 0`, branch at `0x40169FA8 → 0x4016B050`),
    `0x4016B050/B054` load the sensor-frame dimensions `[obj+0xa8]/[obj+0xac]`, align them to
    32×2 (`0x4016B058–0x4016B064`), call `0x40198164(1,W,H,0)` at `0x4016B078`, and zero
    `2*W*H` bytes (`0x4016B07C mul r2,sb,r6`; `0x4016B084 lsl r2,#1`; `0x4016B08C memset`).
  * The independent `0x40169FCC–0x4016A000` block (`ldr r2,[r4,#0xa8]`, `ldr r3,[r4,#0xac]`,
    `(W+0x1F)&~0x1F`, `(H+1)&~1`, `mul`, `lsl #1`) is the **caller-supplied-buffer** branch: it
    recomputes the same 32×2-aligned, 2-bytes-per-pixel requirement and compares it with the
    caller's capacity (`0x4016A008–0x4016A054` error logs at line `0x91d/0x921`).
  * `FUN_40198164` computes `2*(FUN_40198110(W,H)+0x20)` for `param_1=1` (2 B/px buffer) and a
    `~0.75 B/px` buffer for `param_1=0` (used by the `format==0x80` branch).
  * The source descriptor is `{*param_1, param_1[1]=width, param_1[2]=height, …}`; the writer
    first composes it into the working buffer with `FUN_40169C5C` (draw path `FUN_40019ED0`), then scales with
    `FUN_40019ED0` to the requested output `param_2×param_3` and encodes via `FUN_40167418` (called at `0x4016A6AC/0x4016A998/0x4016AAD8`).
  * `param_1[7]` selects a format: `0x80` (16/8-aligned intermediate buffer) or `1` (a draw
    descriptor is re-initialised with `uStack_bc=0x11` before continuing) or otherwise the default
    path; `param_1[5]/[6]` are the current output dimensions.
  * A size-estimate gate uses `param_2*param_3` (`0x4016A314 mul r3,r12,lr`, `0x4016A318
    cmp r3,#0x4b000` = 307,200 = 640×480) and `FUN_40197CCC(0xc)`; it suppresses the file write for
    small outputs on one branch (`0x4016A330 b 0x4016B098`). This is a size gate, **not** a
    dimension descriptor.
* JPEG bitstream: `0x4016D110` (`jpgEncode`, body `[0x4016D110,0x4016D75C)`, 1,612 B) copies
  128-byte tables and calls `0x40199F84` (11 args: dims, strides, quality, destination). That
  wrapper loads the runtime core pointer `[0x40F8203C]` (`0x4019A028` holds `0x40F8203C`) and calls
  it under a lock; `0x4019A0AC` uses `[0x40F8203C+8]`. The core target is UNKNOWN (T-027).
* File: buffer `[0x40F82094+0xC8]`, length `[0x40F82094+0xC4]` (single dereference), open
  `0x4001019C` at `0x40169F74`, write `0x40010330` at `0x4016AF18`, close `0x40010294` at
  `0x4016AF24`. `0x40F82094` is **BSS beyond the image end**, so the written bytes cannot be
  classified statically.

**Stage D grade:** 2 B/px frame and JPEG file write CONFIRMED; "YUV 4:2:2 (NV16/YUYV)" is
PROVISIONAL — the code gives only "2 bytes/pixel" and the function name says "Yuv".

### 3.5 Stage E — generic direct-buffer save (tag `0x401`)

`0x4053E898` (body `[0x4053E898,0x4053EA44)`, 428 B) is a **generic save dispatcher**:

```
0x4053E89C  ldr ip,[r0,#0x18]        ; tag
0x4053E8A0  movw r1,#0x401
0x4053E8A8  cmp ip,r1
0x4053E8B0  bne 0x4053E968           ; JPEG request path
; tag == 0x401:
0x4053E8B4  ldr r6,[r0,#0x0]         ; buffer
0x4053E8B8  ldr r10,[r0,#0x8]        ; length
0x4053EA2C  bl 0x4001019C (open, flags=4)
0x4053E948  bl 0x40010330 (write fd, buf, len)
0x4053E950  bl 0x40010294 (close)
; tag != 0x401: validate tag in {0,1,0x80}, require dims, build descriptor
0x4053E9E4  bl 0x4016B0C4 (JPEG writer)
```

Tag `0x401` therefore means "write this byte buffer as-is". The function has 8 direct callers
(`0x40410E04`, `0x404B81BC`, `0x404BA514`, `0x4052AFAC`, `0x4059AB10`, `0x405ECABC`, `0x4067E960`,
`0x4067EB10`); their containing functions are playback/UI utilities (`PB_1x1Resize_Image_Proc_Create`,
`PB_BufferScaleSave`, `PB_EffectTestCommand`). **No caller is shown to supply tag `0x401`**, so the
raw branch is code-present with unproven use. A sibling conversion dispatcher `0x402AE8AC` compares
format tags `0`, `0x180`, `0x200`, `0x400+` and then calls the writer, which is consistent with a
generic buffer-format matrix that includes a direct-copy (`0x4xx`) family.

---

## 4. Dormant RAW inventory and reachability grades

Grades: **R** = reachable by the shown product path; **P** = present but no product caller shown;
**S** = string/table only. "Bounded" = direct BL + aligned-word search in this image.

| # | Item | Address / evidence | Reachability | Grade |
|---|---|---|---|---|
| 1 | `snapBufAlloc` allocates raw+yuv+rgb+vlc per sensor, `rawBit` aware | `0x40164800`; strings `0x40B08DED/32/59`; 2 BL callers | **R** (called from `0x4012C5FC`, `0x40166EFC`) | CONFIRMED (call); sizes UNKNOWN |
| 2 | `snapBufRawAlloc` raw buffer getter | `0x40167190`; 0 BL callers, 0 word refs | **P** | CONFIRMED (bounded) |
| 3 | `SNAP_CAP_RAW` capture-raw constant/enable | `0x4015EB8C` loads string `0x40B0770E`, creates a thread, stores flag `+0xf4` | **P** (entry has no BL caller) | PROVISIONAL |
| 4 | `saveRaw` frame/file tasks per sensor | entries `0x401C4310/0x401C4020/0x401C5F0C`; strings `0x40B14989/…/0x40B14AB8` | **R at init** — created by `0x401C8F4C` via `0x4000C420` (`0x401C9850/9BBC/9860`) | CONFIRMED (creation); trigger UNKNOWN |
| 5 | `saveRaw`/savePrvFrm init | `0x401C8F4C` body `[0x401C8F4C,0x401C9B18)`; strings `saveRawQueDulSen0..3`, `savePrvFrmSave*`; allocates `W*H*2` per sensor | **R** (one caller `0x4030D990`) | CONFIRMED (call site) |
| 6 | Raw `.RAW` writer with OB stats + 12→16 (`<<4`) + 0x74/0x374 headers | `0x4051F210` (body `[0x4051F210,0x4051F710)`); strings `D:\DCIM\RAW.RAW`, `RAW OB:%d %d %d %d`, `Force 16 bits Raw` | **P** (0 BL callers; likely via table/pointer) | CONFIRMED (code), reachability UNKNOWN |
| 7 | `Clbt_SaveCapRaw` writes `D:\DCIM\RAW_*.RAW` | `0x40521614`, caller `0x40521838` | **R** only through calibration (`Auto OB`/WB region) | PROVISIONAL |
| 8 | `ClbtClacRawSnr` raw stats | `0x4051E3A8`, caller `0x4051F464` | **R** only through the calibration raw writer | PROVISIONAL |
| 9 | `ViewCB_RawData` typed raw callback | `0x4049F0C8`; 0 BL callers; **registered** into object 0 field `+0x148` by `0x404A5D34` (`CaptureSequenceCB`), `0x404A5EAC`, `0x4060F61C` via `0x40185858 → 0x401AD970(0,1,cb)` (`0x401AD9FC str r4,[r0,#0x148]`) | **P/R** — registration present in capture-sequence code; slot consumer UNKNOWN | CONFIRMED (registration), invocation UNKNOWN |
| 10 | `View_RegisterVideoRAWCB` | `0x404A28D4`; 0 BL callers, 0 word refs | **P** (uncalled) | CONFIRMED (bounded) |
| 11 | raw callback target stored by (10) | `0x4049F4CC` stored in the descriptor at `0x404A2974` | **P** | PROVISIONAL |
| 12 | Host RAW flow callbacks | `0x40641754`, `0x4064193C`; records `0x40C12690/9C = {fn,0,0x78}` | **P** (records are not referenced by any literal) | CONFIRMED (presence), dispatch UNKNOWN |
| 13 | raw→`URGENT_CB` request | `0x40641B20`, caller `0x40641DE4`; logs `0x40C128E6` | **P** | PROVISIONAL |
| 14 | `cdspSnapRawCbProcess` / iCatTune raw flow | `0x40193FF8` (body 4,932 B); strings `0x40B10036`, `0x40B10188`, `wb 12bit remap`, `rawCBimgsrc`; stored in CDSP state table `0x40D737B4` | **P** (table handler; dispatcher not resolved) | CONFIRMED (code/table), reachability UNKNOWN |
| 15 | Debug command `rcaraw` → "snap attr raw=1"/"snap cap" | handler `0x4031A820`; table entry `0x40DF9B1C/20`; strings `0x40B566D1/EA` | **S/P** — registered in a console command table; root dispatcher not resolved | PROVISIONAL |
| 16 | Debug command `pvraw` (save pv raw frames) | handler `0x4030CDD8`; table `0x40DF984C/50`; strings `0x40B53C1A`, `0x40B15688` | **S/P** | PROVISIONAL |
| 17 | Debug command `cdsppv` raw converters (`raw2yuv`, `raw10Toraw16`, `raw16ToRaw8`) | handler `0x4036EDF8`; table `0x40DF9ADC/E0`; strings `0x40B717AE/775` | **S/P** | PROVISIONAL |
| 18 | 12-bit / 16-bit capture setters | `0x405D3660` (`FUN_401AD458(0,0x21,2)`), `0x405D76C0` (`…,4)`); 3 and 7 BL callers (calibration/readout) | **R** within calibration/readout | CONFIRMED (calls) |
| 19 | SPI/NAND `rawC` strings in updater | updater `:RAWCBOOT0`, `disk_cmd_rawc.c` | **not image raw** | CONFIRMED contrast |

**Net.** The binary contains a raw-capable capture/save *subsystem* (buffers, tasks, writers), but
the shipping still **save** path is the YUV/JPEG writer. The raw consumers are mostly reached
through state tables, calibration paths or a debug command table — all of which are real code, none
of which is shown to run in the normal shooting flow.

---

## 5. Limitation class: hardware vs architecture vs product

**Verdict: no hardware limit is demonstrated; the evidence points to firmware/product
configuration. Confidence: PROVISIONAL-HIGH.**

Supporting evidence:

1. **The sensor is a Bayer source in firmware's own model.** The CDSP buffer classifier separates
   "RAW sensor" from "YUV sensor" (`0x40C127ED` / `0x40C127D1`), the raw callback carries a
   first-pixel CFA order, and auto-OB reports four channels `[r,gr,b,gb]`.
2. **The CDSP is configurable for raw output.** The shipped SDK strings include
   `SP5K_MODE_CFG_PREVIEW_CDSP_RAW_CFG/_GET`, `SP5K_MODE_CFG_PREVIEW_CDSP_RAW_CUST_CFG_GET`,
   `sp5kModePreviewRawList_t`, `rawid`, and `sp5kDispUrgentCallbackSet`. These are preview-mode
   APIs; they configure the same CDSP component that also serves still capture (different mode
   configuration), which is an inference, not a demonstrated still-mode path.
3. **The still buffer pool is raw-aware.** `snapBufAlloc` sizes raw buffers with `rawBit`; the
   `saveRaw` task engine allocates `W*H*2` per sensor at init.
4. **The capture bit width is set explicitly** (12-bit/16-bit setters) from readout/calibration
   code, so the capture readout is not fixed to 8-bit YUV.
5. **The only "YUV" fixed points are in the app's output path**, not the sensor/ISP input.

What could still be a *real* limit (not excluded by static evidence):

* the CDSP firmware (not in this image) might refuse raw output in the product's still mode
  configuration even if the API exists;
* the product mode tables might allocate zero raw size (`rawBit`/raw size are runtime BSS values);
* the fitted sensor could emit a packed 10-bit format that the 8/12/16 stride model does not cover
  (`raw10Toraw16` exists only as a debug converter string).

These are runtime/mode-table questions, not instruction-set or sensor-interface contradictions.

---

## 6. DNG representability (analysis only)

If a Bayer frame at stage B were captured, a DNG needs the fields below. "Available" means the
firmware contains the datum or the code that produces it; "value" is not claimed where it lives in
BSS/IQ resource files.

| DNG element | Needed | Status in this image | Evidence |
|---|---|---|---|
| ImageWidth/Height, ActiveArea | yes | **Available at frame descriptor** (`width`,`height`; crop/OB regions exist separately) | `0x4049F0C8` descriptor; `AUTOOB REGION 0/1`, `BayerCrop` strings |
| CFARepeatPatternDim (2,2) + CFAPattern | yes | **Available** — explicit selector and first-pixel strings | `0x4049F160–0x4049F1AC`, strings `0x40BAD6FD…` |
| BitsPerSample | yes | **Available** — 8/12/16 raw mode | `0x4051E460–0x4051E4F4`, `0x405D3660/76C0` |
| BlackLevel (per CFA) | yes | **Available in principle** — auto-OB per channel, 10/12-bit logs (format strings); calibration saves dark frames | `0x40B0737F`, `0x40B077C8`, `0x40B37DDE`, `CLBT_OB > R,G,B (10/12 bits)`, `Clbt_SaveCapRaw` |
| WhiteLevel | yes | **Derivable** — 12-bit ⇒ 4095; the save path left-shifts 12-bit by 4 into 16-bit ⇒ 65520 | `0x4051F508 ldrh`, `0x4051F510 lsl r2,r2,#4`, `0x4051F514 strh`; `Force 16 bits Raw` |
| ColorMatrix1/2 | yes | **Present as IQ field names**, values in IQ/RO_RES tables (not in APP) | `Color matrix0/1`, `Color matrix`, `Color matrix2` strings |
| AsShotNeutral / WB | yes | **Present** — WB gains exist and are applied to raw in the tuning flow | `pre wb gain set %d %d %d %d`, `wb 12bit remap`, `wb 8bit remap` |
| CalibrationIlluminant | optional | **Not found** | — |
| Lens/optics metadata | optional | **Partly** — `LensModel` strings; EXIF carries focal/aperture | `ActLog_LensModelSet`, `EXIF` IFD init |
| Camera model / software | yes | **Available** | `FUJIFILM DIGITAL CAMERA FINEPIX X-HF1` (`0x40B929B8`), EXIF IFD init |
| Uncompressed/packed layout | yes | **Partly** — stride formulas; packing order (MIPI vs left-aligned) UNKNOWN | `0x4051E460…` |
| DNG/TIFF-IFD writer | yes | **MISSING** — only a JPEG EXIF APP1 writer exists | `exifAPP1Write` (`0x40B10C06`), `exif_hdr.c`; no DNG token; one `TIFF header error` is an EXIF *parse* message |
| Per-unit calibration retrieval for stills | yes | **MISSING/UNKNOWN** — calibration data is written to `D:\DCIM\RAW_*.RAW` and IQ BINs, but no still-capture reader is shown | `0x40521614`, `IQ\LSCIQ.BIN`, `A_:\RO_RES\IQ\*` |

**Missing to make a DNG:** (1) a TIFF/DNG container writer (the EXIF module writes APP1 segments for
JPEG only); (2) a defined still-raw retrieval path for black level/LSC/CCM per unit; (3) the exact
packed-raw layout of the fitted sensor; (4) colour-matrix/WB values (they live in IQ resources
outside this image). Dimensions, CFA pattern, bit depth and white level are the parts already
available in the capture code.

---

## 7. Constraints and shooting-flow implications

| Constraint | Evidence | Reading |
|---|---|---|
| Frame buffer size | `0x40169FEC` `W*H`, `0x4016A000` `<<1`; `0x40198164(1,…)` = `2*(f(W,H)+0x20)` | The writer needs **2 B/px**; a 12-bit raw frame is 1.5 B/px and 16-bit is 2 B/px, i.e. the same order as the existing YUV buffer |
| Raw buffer pool | `snapBufAlloc` logs `0x40B08DED`/`0x40B08E32`; related SDK string `0x40B0AD85 "Total size: raw %d, yuv %d, total %d"`; `saveRaw` init allocates `W*H*2` **per sensor** | Raw capture adds a buffer at least the size of the YUV frame; with 1 GiB DRAM (photographed unit) this is not a capacity blocker for a single frame, but the pool adds per-sensor copies |
| Single shared output buffer | `0x40F82094+0xC8/+0xC4`; setup/teardown `0x401A0C98` at `0x4016B0AC`/`0x4016B010`; append/len `0x401A096C` | The write path is **single-buffer**, allocated and freed per save — not a ring |
| Synchronisation | `snapTaskInitSem` (`0x4016B680`), `DIQ_FLSUH_SEM` (EXIF flush, `0x401A0C98`), `yuvCbMoreCondition`, `saveRaw*Sem*`, `saveRawQueDulSen0..3` | The pipeline is task+semaphore serialised; a raw save would contend with the same YUV/JPEG sequence unless given its own buffer/task (the `saveRaw` engine already is such a task set) |
| Output-size gate | `0x4016A314/18` (`param_2*param_3 < 640*480+1` and `FUN_40197CCC(0xc)`) | Small outputs skip the file write on one branch; unrelated to raw, but it is the only dimension-based branch in the writer |
| Write length check | `0x40010330` compares returned count with requested length (T-026) | Write failures are detected per call; no retry/ring is shown |
| Bandwidth | VFS write `0x40010330`; no timing data | Throughput UNKNOWN; a 12 MP 12-bit frame is ~18 MB, 16-bit ~24 MB |

Illustrative only (do **not** treat as the product resolution): the debug filename templates in the
image include `D:\IMG3648x3504.raw` and `D:\RAW\IMG2048X1536.raw`. At 3648×3504, 12-bit raw is
≈19.2 MB and 16-bit ≈25.6 MB.

---

## 8. Secondary feature-area inventory (for the roadmap)

Brief; the RAW analysis above is the primary deliverable.

| Feature area | Best current subsystem identification | Data-driven vs hardcoded | Offline-study feasibility | Confidence |
|---|---|---|---|---|
| Film simulations | UI/effect layer: `ViewMenuFilmSimuCfgVirtualScreen`, `FilmFilterSubLcdDrawer`, `View_DrawFilmSimuFilter`, `nXFilterSelect`; effect index flows to `ViewOsdMainDrawFilmCameraModeGetFilmImgRes` | selection is data/index driven; per-filter parameters likely in IQ/effect resources (outside APP) | Medium: map selector IDs to resources by table/xref study | MED |
| JPEG parameters | writer `0x40169F14`: quality default 400 (`[obj+0x134]` override), `FUN_4016D074` size estimator, DQT copy at `0x4016D110`, `PbMenuQualityDrawer` | default hardcoded; quality/menu data-driven | High: self-contained, already partly traced | MED-HIGH |
| UI-menu behaviour | `SetupMenu*Drawer`, `ViewMenu*`, `MenuTup_*`, menu tables; ~200 named drawer functions | menu structure data-driven, labels/strings hardcoded | High but large; start from one menu family | MED |
| Film-camera mode restrictions | `FilmCamMode*`, `ViewOsdMainDrawFilmCameraMode*`, `SetupMenuXhalf`, `SetupMenuContactSheet`, `FilmCamCfgMenuDrawer` | likely hardcoded state machine + settings | Medium: bounded to the mode state machine | LOW-MED |
| Shooting controls/settings | `SetupMenu*`, `ActLog_*` structs, settings model, `SetupMenuReset*` | data-driven with NVRAM defaults | Medium-high | MED |
| Metadata/file organisation | `exif_*` modules (`exif_hdr.c`, `exif_ifdinit.c`, `exif_filemake.c`), `store_action.c`, `ICAT0001.JPG` default name, DCF-like numbering | templates + tables; mostly hardcoded | High: EXIF IFD init tables are enumerable | HIGH |

---

## 9. Evidence, limits and alternatives

### 9.1 Negative controls (run, not asserted)

`python3 scripts/disassembly/t103_verify.py` → **58 passed, 0 failed, exit 0**. The controls are
deliberately adversarial:

* **NEG-1**: the code's stride test classifies a YUV 4:2:2 buffer (stride = 2×width) exactly as a
  16-bit raw frame, and any buffer with stride = 3×width/2 as 12-bit raw. **Stride alone
  can never prove "Bayer"**, so the report classifies stages via descriptor **source id + CFA
  field**, not stride. A YUV buffer would *not* be called Bayer by these checks.
* **NEG-2**: `0x40F82094` is BSS beyond the image end, so the bytes written to the file cannot be
  identified statically (matches T-026's UNKNOWN).
* **NEG-3**: no `DNG` token/filename exists; the single `TIFF` string is an EXIF **parser** error.
  Letter runs that merely contain "DNG" occur inside binary data and are rejected as false
  positives.
* **NEG-4**: updater "raw" strings are `rawC` NAND/flash storage (`:RAWCBOOT0`,
  `disk_cmd_rawc.c`), not image RAW.
* **NEG-5**: `raw2yuv` / `raw10Toraw16` are command strings, not function entries.
* **NEG-6**: a function with zero BL callers can still be a dispatch-table handler
  (`cdspSnapRawCbProcess`), so "no caller" is bounded, not "dead".

### 9.2 Alternatives considered

1. **The 2 B/px source might be packed RGB rather than YUV.** The writer's `param_1[7]==0x80`
   branch uses a different geometry and a smaller intermediate buffer, and the name "Yuv" is a log
   label, not an instruction. The default branch and the buffer arithmetic are consistent with YUV,
   but exact sub-sampling/layout remains PROVISIONAL.
2. **The raw buffers might be allocated with size 0 in the product config.** The allocator is
   size-parameterised and the sizes live in BSS; a zero-size raw allocation would still leave the
   code present. This is the strongest alternative to "raw is produced in the product path" and is a
   T-105 validation target.
3. **`ViewCB_RawData` could be a preview-only diagnostic**, invoked from a view/OSD path, not the
   still pipeline. Its strings say "ViewCB"; the still raw callback is `cdspSnapRawCbProcess`.
4. **The debug command table might be unreachable in production** (no root dispatcher literal was
   found; only nested table references). Presence is confirmed; exposure is not.
5. **The `0x401` tag path might be used only by effect tests/playback**, not stills. No caller is
   shown to pass `0x401`.

### 9.3 Bounded negatives — exact scope

* No direct BL/BLX-imm caller and no aligned-word reference for `0x404A28D4`, `0x40167190`.
* No direct BL caller for `0x4049F0C8`; it is stored in object 0 field `+0x148` by three wrappers
  (registration CONFIRMED) and would be invoked through that slot (consumer UNKNOWN). `0x40193FF8`,
  `0x4051F210`, `0x4031A820`, `0x4030CDD8`, `0x4036EDF8` have no direct caller; each is table-stored
  or has an unproven indirect route.
* No in-image reader of the `0x40D73350` JPEG table (T-027) and no root dispatcher literal for the
  console table `0x40DF96xx`; nested entries are referenced by their own handlers.
* These searches cover **A32, aligned words, this image only**. Computed targets, `movw/movt`
  constructed addresses, non-A32 modes, CDSP firmware, other boot stages and runtime registration
  are not excluded.

### 9.4 Tool/environment limits

* Whole-image Ghidra auto-analysis did not complete; function boundaries for table entries are
  Ghidra-created where quoted, otherwise the nearest-prologue heuristic is flagged as such.
* REA MCP provider unavailable (`GHIDRA_INSTALL_DIR` unset). Recorded rather than worked around.
* No execution, no emulation, no device interaction; all runtime values (buffer sizes, mode
  selection, CFA in use, actual sensor bit depth) remain UNKNOWN.

---

## 10. Reproduction

```
python3 scripts/disassembly/t103_scan.py      # marker/xref inventory, exit 0
python3 scripts/disassembly/t103_census.py    # direct-call census (BL/BLX only), exit 0
python3 scripts/disassembly/t103_verify.py    # 58 checks incl. 9 negative-control checks, exit 0
```

Ghidra (per-function, reproducible):

```
analyzeHeadless <proj> <name> -import firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
  -processor ARM:LE:32:v7 -loader BinaryLoader -loader-baseAddr 0x40000000 -noanalysis \
  -scriptPath scripts/disassembly -postScript t103_decomp.java <out.txt> <hex>...
```

| Artifact | SHA-256 (scripts, at handoff) | Exit |
|---|---|---|
| `scripts/disassembly/t103_lib.py` | `b37a4af1f7bb38c72e62a8852da36118a22268fb17b1696c0b059a21034b0010` | — |
| `scripts/disassembly/t103_scan.py` | `06e8a5854d60bd22ec5fa39c994e93cd77d54b09db12f36da037366ea7878e37` | 0 |
| `scripts/disassembly/t103_census.py` | `91a950c6cfe2e8e92e9af165b451ad20a651b4239a9d79724c4a902138754c4b` | 0 |
| `scripts/disassembly/t103_verify.py` | `0ca352bdc7b82acc2ebd7459978d9ada1a54c049fe331ef88186fbc48adb3939` | 0 |
| `scripts/disassembly/t103_decomp.java` | `cddc7a7b35dd2ca24f2ee2f6cb0809eae5d3fc7241b6c9cab7842637adedb578` | 0 |

All are read-only and hash-gated. The report's own hash is reported in the handoff message (a file cannot contain its own final
hash); `t103_verify.py` changes whenever an assertion is added, so re-hash before citing a value.

---

## 11. What T-105 must validate (independent)

1. **Instruction words and ranges** — re-run `t103_verify.py` and independently decode the words at
   `0x40169FCC…0x4016A000` and `0x4016B050–0x4016B08C`, `0x4053E89C/E8A0/E8A8`, `0x4049F160–0x4049F1AC`, `0x4051E460–0x4051E4F4`,
   `0x401C9850/9860`, `0x40DF9B1C/20`, `0x40D737B4`.
2. **The CFA field interpretation** — is `desc+0x13 & 0x7f` really the sensor first-pixel order, or
   a generic format field that happens to select those strings? Check the producer of the descriptor
   (the callback's caller/table) and another consumer of the same field.
3. **The raw-buffer claim** — find the store that sets the snapshot raw size (`snapBufAlloc` reads
   `[obj+0x1e4/+0x1ec]` and BSS tables); decide whether the product config sets it non-zero. This is
   the single most decisive check for "raw exists at still capture".
4. **The limitation-class verdict** — look for a CDSP-side input-format restriction (packed 10-bit
   only), and for a mode-table branch that marks the fitted sensor "YUV" (the classifier has that
   branch).
5. **The DNG gap** — verify that black level/LSC/CCM are only retrievable through calibration
   resources (`A:\RO_RES\IQ\*`, `D:\DCIM\RAW_*.RAW`) and not through a still-capture API.
6. **The bounded negatives and the registration** — identify the consumer that loads object 0
   `+0x148` and decide whether it runs during still capture; search for `movw/movt` construction of
   `0x404A28D4` / `0x40167190`.

**Single best next experiment:** trace the two callers of `snapBufAlloc` (`0x4012C5FC`, `0x40166EFC`)
forward to the stores of the per-sensor raw size and `rawBit`, and determine whether the product's
mode/sensor configuration sets a non-zero raw size. That converts "raw is modelled" into "raw is
allocated in the shipping still path" (or refutes it) with a small, bounded, static check.

---

## 12. Proposed summary wording for the lead (not applied)

> **T-103 — RAW feasibility (static, 2.00 APP).** The still writer `0x40169F14`
> (`snapYuv2ExifJpgWrite`, `[0x40169F14,0x4016B0C4)`) copies/converts its source descriptor into a
> **2-byte-per-pixel** working buffer at the sensor dimensions `[obj+0xa8]×[obj+0xac]`
> (`0x4016B050–0x4016B08C`), scales/encodes it
> (`FUN_40167418`; `jpgEncode 0x4016D110` via runtime pointer `[0x40F8203C]`) and writes it through
> `0x4001019C`/`0x40010330`/`0x40010294`. Before that, the firmware models a **Bayer raw frame**
> explicitly: `ViewCB_RawData 0x4049F0C8` reads `{width,height,stride,buffer}` and a
> `+0x13 & 0x7f` first-pixel selector whose jump table (`0x4049F174`) maps 0/1/2/3 to
> GR/RG/BG/GB; stride selects 8/12/16-bit (`0x4051E460–0x4051E4F4`); the snapshot pool
> `snapBufAlloc 0x40164800` allocates raw **and** yuv sizes with `rawBit`, and a `saveRaw` task
> engine (`0x401C8F4C`, entries `0x401C4310/0x401C4020/0x401C5F0C`) is created at init with
> `W*H*2` buffers per sensor. A dormant RAW save stack exists: `.RAW` writer `0x4051F210` (OB stats,
> 12→16 `<<4`, 0x74- and 0x374-byte metadata blocks), `Clbt_SaveCapRaw 0x40521614`, `ClbtClacRawSnr 0x4051E3A8`,
> iCatTune raw flow `0x40193FF8`, host raw callbacks `0x40641754/0x4064193C`, and debug commands
> `rcaraw` (`0x4031A820`, sets "snap attr raw=1"/"snap cap"), `pvraw` (`0x4030CDD8`) and
> `cdsppv` (`0x4036EDF8`) in the console table `0x40DF96xx`. **Reachability:** `snapBufRawAlloc` and
> `View_RegisterVideoRAWCB` are uncalled/unreferenced (bounded); `ViewCB_RawData` has no BL caller but
> is **registered into object 0 field `+0x148` by `CaptureSequenceCB` (`0x404A5D34`) and two other
> wrappers** (`0x40185858 → 0x401AD970`, store at `0x401AD9FC`); `cdspSnapRawCbProcess` is a CDSP
> state-table handler (`0x40D737B4`). The raw consumers are calibration/tuning/debug paths plus this
> capture-sequence registration; none is shown to fire in the normal shooting flow. **Limitation class:** no hardware limit demonstrated —
> Bayer source, CDSP raw-output configuration, raw-aware still buffers and explicit 12/16-bit
> capture setters all exist; the JPEG-only product behaviour is a firmware/product-configuration
> choice (PROVISIONAL-HIGH, runtime untested). **DNG:** dimensions, CFA, bit depth, white level and
> (in principle) per-channel black level are available; **missing** are a DNG/TIFF-IFD writer, a
> still-raw calibration retrieval path, and the packed-raw layout spec. **Next check:** the two
> `snapBufAlloc` callers and the stores of the per-sensor raw size/`rawBit` decide whether raw is
> allocated in the shipping still path.
