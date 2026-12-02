# T-275 — Does the stage that loads the APP copy the image's trailing block to `0x3F000000`?

**Task:** T-275 (Linear `XHF-469`), disassembly-analyst. Owner direction 2026-12-02 (Brief C).
Static, read-only, offline. No device interaction, no emulation/execution, no writes under
`firmware/`, no extraction, no Linear/Notion writes. The legacy repository was not read.
`firmware/original/` was opened read-only and the four containers were hashed before any
container byte was interpreted. Nothing here is promoted — the lead owns canonical grades after
independent validation.

**Script:** `python3 -I scripts/disassembly/t275_loader_copy.py` → **56 checks, 0 failed, rc 0**
(rc 1 on a self-check failure; exceptions on missing/mismatched pinned inputs). Two consecutive
`--summary` runs are byte-identical (output SHA-256 `212b537c…d2ac64`). Script SHA-256
`93befa50803f794b1d15b63fa51485594c8bcc1b3de1799718948f6486c703fd`.

---

## 0. Inputs, conventions, result

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified, fail-closed) |
| First stage / updater | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (re-verified) |
| Containers | `firmware/original/{1.01,1.20,1.30,2.00}/FPUPDATE.DAT`, hash-verified against `container-map.md` §1; read in place, nothing extracted |
| Block | 1,652 B (`0x674`), SHA-256 `d84750d2654065b9908e6d7651af2bc1aa9ac517e7561b563e5cb97008b79a6b`, taken from the 2.00 APP slice at file offset `0xE37C00` |
| zImage | container `[0x82C3D20,0x84C0D90)`, 2,084,976 B, SHA-256 `877dc1b0…5cd5118`; gzip member at `+0x3193` |
| SquashFS | container `[0x86C3D20,0x8FD2820)`, 9,497,344 B, SHA-256 `8c8602a0…84b113` |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash gate, branch arithmetic); Capstone 5.0.7 (second decoder only); own raw-word decoders for rotated immediates, MOVW/MOVT (A32 and a bounded Thumb-2 scan) and LDR-literal. No Ghidra/REA: every claim is a byte/bit fact. |
| Mapping | `VA = 0x40000000 + slice_offset` is the **PROVISIONAL** link mapping; physical placement UNKNOWN. Container offsets are absolute file offsets. Every range is end-exclusive `[start, end)`. |

### Bottom line

| ID | Claim | Grade |
|---|---|---|
| **T275-C1** | **No held loader contains a copy of the APP image's trailing block.** The updater has no `0x3F000674`/`0x674`/`0x40E37C00`/`0xE37C00`/`0xE38400`/container-offset materialisation anywhere (DPI immediate, MOVW/MOVT A32 pair within `0x40` B, bounded Thumb-2 pair, LDR-literal, or aligned raw word), and exactly **one** copy/memset call has destination exactly `0x3F000000`: `0x4000F200 memcpy(0x3F000000, [0x400A2CB8+4]+0x800, 0x4000)`, whose source is a `malloc(0x10000)` work buffer filled at `+0x800` by a device read (`op 0xa`), not an image-tail address. | **FAIL as stated (scoped negative)**, plus one named alternative source (below) |
| **T275-C2** | **The updater has no APP-specific placement.** Its only image-load path is the monitor/`boot` file loader: read the whole file (`size`) into a `malloc(size)` buffer, DMA the whole image to the caller-supplied entry address (default `0x40000000`), call `0xB34`, then — **when that address is `0x40000000`** — call `loaded_image+0x200` before `blx entry`. In all four APP builds, `+0x200` is the 12-word stub ending `b 0x40000338`, i.e. the APP's own in-image tail copier. The loader itself never copies the tail. | **PASS (load path)**; the composition call is **CONFIRMED (DIRECT)** as a mechanism; whether it runs / which file is loaded is **UNKNOWN** |
| **T275-C3** | **No container/component header describes the block.** The header is six absolute offsets, no per-component length or address; HDR3 is a 21-record path-name list; the trailer and `DRAMPAR3V` block contain no `0x674`/`0x800`/`0x780`/block-VA/destination field. The APP image itself has no header (byte 0 is the A32 exception vector table). | **FAIL as stated (PASS of the negative)** |
| **T275-C4** | **Version consistency is explained by per-build in-image constants, not by any loader rule.** The copy loop and its dest/len/`0xB34` pools are byte-identical in all four APP builds; the only changing loader-side words are the source literal at APP `+0x7D0` (the block VA of that build: `0x40D77A00`/`0x40D7EE80`/`0x40D87400`/`0x40E37C00`) and its `+0x1FF` marker at `+0x7A8` (which is the block *component offset* `+0x1FF`, not the VA). The `-0x800`/`-0x780` difference is carried by exactly those two words. | **PASS** |

**One-sentence result:** no held loader contains a trailing-block copy — the only loader-side
`0x3F000000` copy is a 16 KB staging copy of device-read data, and the only *loader-side* route
to the APP's own `0x40000338` copier is the updater stub's post-load call to
`loaded_image+0x200`, a mechanism that is direct but whose execution and input file remain
outside the held bytes.

---

## 1. C1 — updater materialisation and writer census

The first-stage window `[0x200,0xA2C00)` re-hashes to `4bdcdb06…4048976` in **all four**
containers (C0h), so the 2.00 updater slice is the held first stage of every supplied version.

### 1.1 The complete rotated-immediate set in `[0x3F000000, 0x3F010000)`

Raw LE words re-read at each VA (`w(off)` in the script = slice file offset; `VA = 0x40000000+off`):

| VA | Word | Instruction | Role |
|---|---|---|---|
| `0x40001348` | `E284043F` | `add r0,r4,#0x3F000000` | DRAMPAR3 restore: tail-zero base `0x3F000200+len` |
| `0x4000F1F4` | `E3A0043F` | `mov r0,#0x3F000000` | **the one content-copy destination** (§1.4) |
| `0x4000F21C` | `B3A0343F` | `movlt r3,#0x3F000000` | metadata base `+0x1FC` (conditional, bit 27 of `[0x400A2CB8]`) |
| `0x4000F228` | `E3A0343F` | `mov r3,#0x3F000000` | metadata base `+0x1F8` |
| `0x4006DEC8` | `03A0443F` | `moveq r4,#0x3F000000` | mask/value passed to `0x4007350C`/`0x40073474` (clock-register RMW) |
| `0x40070CA0` | `E3A0143F` | `mov r1,#0x3F000000` | mask passed to `0x40073474` |
| `0x40071DB8` | `E3A0243F` | `mov r2,#0x3F000000` | mask passed to `0x40073734` |
| `0x4007EBDC` | `E355043F` | `cmp r5,#0x3F000000` | lower-bound clamp in a cache/DMA range helper |
| `0x4007EBE0` | `33A0543F` | `movlo r5,#0x3F000000` | the clamp itself |
| `0x40081968` | `E265143F` | `rsb r1,r5,#0x3F000000` | length of a cache op over the exception stacks (`+0x10000`) |
| `0x40081F00` | `E350043F` | `cmp r0,#0x3F000000` | cache-maintenance guard (`bxlo lr`) |
| `0x40081F70` | `E350043F` | `cmp r0,#0x3F000000` | cache-maintenance guard (`bxlo lr`) |

Only three of the twelve are write bases (`0x4000F1F4`, `0x4000F21C`, `0x4000F228`). The
`0x4006DEC8`/`0x40070CA0`/`0x40071DB8` values are **not addresses**: `0x40073474` masks its
argument (`and r5,r4,r5`) and ORs it into `[0x10004000+0x48]`, and `0x40073734` does the same
into `[0x10000180]` (`0x4007348C/0x4007349C`, `0x40073768/0x40073770`) — clock/reset bit values.

### 1.2 Literal pools and pairs

- LDR-literal pool values in the window (distinct value: number of `ldr Rt,[pc,#imm]` sites):
  `0x3F000000`: **0**; `0x3F000200`: 20; `0x3F004000`: 3; `0x3F00404A`: 2; `0x3F0043FC`: 1;
  `0x3F004410`: 1; `0x3F004FBC`: 1; `0x3F004FFC`: 1; `0x3F00D000`: 3; `0x3F00F800`: 2;
  `0x3F00FC10`: 1; `0x3F00FC1F`: 1.
  (Table-page and stack values; the only content-staging literals are `0x3F000200` and
  `0x3F00D000`.)
- A32 MOVW/MOVT: 1,892 mov16 sites; **zero** pairs (same `Rd`, opposite kind, within `0x40` B)
  build a value in the window. Positive control: a synthetic `movw r0,#0`/`movt r0,#0x3F00`
  pair is detected as `0x3F000000`.
- Bounded Thumb-2 MOVW/MOVT pair scan (all halfword offsets, same `Rd`, within `0x20` B):
  4 candidate mov16 halfwords, **zero** window pairs; a synthetic Thumb `movw r0,#0`/
  `movt r0,#0x3F00` is decoded as `0x3F000000`.
- No A32 immediate, mov16 half, literal or raw aligned word in the whole 666,112-byte slice
  equals `0x674`, `0xE37C00`, `0xE38400`, `0x40E37C00`, `0x40E38400`, `0x8FE3D20`, `0x9E1C120`,
  `0x9E1D16A` or `0x9E1CA70`. The block *length* `0x674` is therefore nowhere in the updater in
  any encoding. (Note: an earlier draft that scanned Capstone's linear decode produced a false
  `0x674` at `0x4009A4B0` — a data word decoded as `mov`; the census now uses only the three
  self-consistent A32 encodings plus raw aligned words.)

### 1.3 Every store into the window reached from a known materialisation

A bounded forward walk from the 48 materialisation seeds tracks registers through
`mov/movw/movt/mvn`, LDR-literal, `add/sub/orr/and/bic/rsb #imm`, applies conditional writes
unconditionally (over-approximation) and branches both ways. It converged in **2,343 steps /
2,343 states**, with 83 loop back-edges not followed (`--summary` details). The store set is
exactly:

| Site | Instruction | EA | Role |
|---|---|---|---|
| `0x400005E8` | `str r3,[r2]` | `0x3F004000` | page-table builder (L1 slot) |
| `0x400005F4` | `str r0,[r2,#4]!` | `0x3F004004` | page-table builder |
| `0x40000634` | `str r1,[r3,#4]!` | `0x3F004414` | page-table builder (L2 fill) |
| `0x4000064C` | `str r2,[r3,#0xFC0]` | `0x3F004FC0` | L1 slot for VA `0x3F000000` |
| `0x40000658` | `str r1,[r3,#4]!` | `0x3F004FC4` | page-table builder |
| `0x400007CC` | `str r2,[r3]` | `0x3F004000` | global cache-invalidate helper (`0x0001D406`) |
| `0x4000F220` | `strlt r2,[r3,#0x1FC]` | `0x3F0001FC` | boot-metadata word (conditional) |
| `0x4000F22C` | `str r2,[r3,#0x1F8]` | `0x3F0001F8` | boot-metadata word |
| `0x4001233C`–`0x40012354` | five `str` | `0x3F00D000…D010` | `{image,len,entry,handoff+0xC,+0x10}` |

No store writes `[0x3F000000, 0x3F0001F8)` or `[0x3F000200, 0x3F004000)` through an immediate
base. **Blind spot:** register-offset stores (`str Rt,[Rn,Rm]`) are not modelled by this walk, so
a store whose base is a window value from §1.1 and whose offset is a register is not excluded;
the immediate-offset census and the call census cover every store form actually present at the
48 materialisations.

### 1.4 Copy/memset calls with a window destination

543 calls to `memcpy` (`0x400881B4`, byte loop, `r0=dst,r1=src,r2=len`), `memset`
(`0x40088230`, `r0=dst,r1=val,r2=len`) and the DMA mem-op engine (`0x40068ED0`) were inspected
(direct `bl` plus `blx rN` with an LDR-literal helper); 504 have no statically resolved
destination (argument/opaque). Exactly seven resolve into the window:

| Site | Call | Dest | Source / length |
|---|---|---|---|
| `0x40001344` | `bl memcpy` | `0x3F000200` | `r1=[0x3F00D00C]`, `r2=[0x3F00D010]` (handoff +0xC/+0x10); len `≤0x3E00`, ptr restricted to `0x8xxxxxxx`/`0xAxxxxxxx` |
| `0x4000B6A8` | `bl memset` | `0x3F000200` | `0`, `0x200` |
| **`0x4000F200`** | **`bl memcpy`** | **`0x3F000000`** | **`[0x400A2CB8+4]+0x800`, `0x4000`** |
| `0x40011D88` | `blx r3` (memset) | `0x3F000200` | `0`, `0x3E00` (USB vendor path) |
| `0x40011D9C` | `blx r3` (memcpy) | `0x3F000200` | `[r5+0x24]`, `[r5+0x28]` (struct) |
| `0x40013850` | `blx r3` (memset) | `0x3F000200` | `0`, `0x3E00` (ISP path, role PROVISIONAL) |
| `0x40013864` | `blx r3` (memcpy) | `0x3F000200` | `r4`, `r5` (call arguments) |

Also `0x4000B6B8` is `vfsRead(fd, 0x3F000200, 0x200)` — a 512-byte **file header read** into the
staging area (not `0x3F000000`).

**The single `0x3F000000` copier, instruction-accurate** (slice offsets `[0xF1F0,0xF204)`):

```
4000F1F0  E5941004  ldr  r1,[r4,#4]        ; r4 = [0x4000F1BC pool] = 0x400A2CB8; +4 = bufA
4000F1F4  E3A0043F  mov  r0,#0x3F000000    ; destination
4000F1F8  E2811B02  add  r1,r1,#0x800      ; source = bufA + 0x800  (fixed buffer offset)
4000F1FC  E3A02901  mov  r2,#0x4000        ; length = 0x4000 (fixed)
4000F200  EB01E3EB  bl   0x400881B4        ; byte memcpy(r0=dst,r1=src,r2=len)
```

Where the source buffer comes from — re-read raw words, not inferred:

```
4000F614  E3A00801  mov  r0,#0x10000       ; malloc(0x10000)
4000F670  E59F15C4  ldr  r1,[pc,#0x5C4]    ; → pool 0x4000FC3C = 0x400A2CB8
4000F678  E5810004  str  r0,[r1,#4]        ; bufA = malloc(0x10000)
4000FB40  E5961004  ldr  r1,[r6,#4]        ; r6 = 0x400A2CB8
4000FB44  E5983060  ldr  r3,[r8,#0x60]     ; device-#1 method slot
4000FB48  E3A0000A  mov  r0,#0xA           ; op 0xA
4000FB4C  E2811B02  add  r1,r1,#0x800      ; destination bufA + 0x800
4000FB50  E3E02000  mvn  r2,#0             ; length = -1 (device-defined)
4000FB54  E12FFF33  blx  r3
```

So the source is the bytes that device-`#1` `op 0xA` deposited at `bufA+0x800`; the copy offset
`0x800` and the length `0x4000` are fixed buffer/staging constants, **not** image-size-derived.
The `+0x1F8/+0x1FC` metadata stores are skipped on the plain-file path (bit 27 of
`[0x400A2CB8]` clear → `beq 0x4000F230` at `0x4000F210`).

### 1.5 C1 verdict and the one alternative

**No updater code copies a region at or near the APP image's end.** There is no
`size−0x800`-style arithmetic: `0x674` and every image/container constant are absent in all
materialisation forms, the source is a fixed `+0x800` offset of a heap buffer, and the length is
a fixed `0x4000`.

**Named alternative (not a tail copy, but a held-stage writer of the same window):** on any
card/raw boot that reaches the task, `0x4000F1B0` stages 0x4000 bytes of **device-read** data at
`0x3F000000` before the jump (the task is created only after the file open/size/read or the raw
pseudo-path succeeds). If device `#1`'s `op 0xA` returns bytes identical to the
`0x674` block, this copy would place it there, in whole or in part (content is UNKNOWN; length
`-1` is device-defined). This is the only way a *held* updater could write the block without
carrying it, and it is the reason T-267's "no held component carries the bytes" does not by
itself exclude a held updater writer. It is not a descriptor-based or image-tail copy, so it
does not change the FAIL above.

---

## 2. C2 — the updater's image-load path

### 2.1 Entry and the whole-file read

The monitor command `boot <file> [addr]` (`0x40009D84`) defaults `addr` to `0x40000000`
(`E3A04101` at `0x40009D98`) and tail-calls `0x4000F270` (`0x40009DDC b 0x4000F270`). The
same function is called from the updater's boot decision (`0x400009C4`) as the fallback after
the card-ISP path `0x4000FC70` (T-041 §4.2/T-072 §2.4).

```
4000F274  E3510000  cmp  r1,#0
4000F278  03A01101  moveq r1,#0x40000000     ; default load/entry address
...
4000F5FC  E59F3638  ldr  r3,=0x400A2CB8
4000F60C  E583500C  str  r5,[r3,#0xC]        ; size = vfsFileSizeGet(fd)
4000F614  E3A00801  mov  r0,#0x10000         ; bufA (stub area) = malloc(0x10000)
4000F678  E5810004  str  r0,[r1,#4]
4000F6F4  E2859F7F  add  sb,r5,#0x1FC        ; image buffer size = align(size)
4000F6FC  E3C99F7F  bic  sb,sb,#0x1FC
4000F704  E1A00009  mov  r0,sb
4000F714  E5830010  str  r0,[r3,#0x10]       ; bufB = image buffer
4000FA64  E5961010  ldr  r1,[r6,#0x10]       ; bufB
4000FA68  EB00C333  bl   0x4004073C          ; vfsRead(fd, bufB, size)
```

The read requires `read() == size` (`0x4000FA6C subs fp,r0,r5`), and the task is created with
entry `0x4000F1B0` (`pool 0x4000FC68`) after the `op 0xA` device read (§1.4). Nothing here is
APP-specific: the destination is an argument, and the source is the whole file from its start
(the lseek argument rotation at `0x4000FA54` remains UNKNOWN, T-072 §5.4, but a non-zero seek
produces a short read and aborts).

### 2.2 The stub: DMA to the entry, then the special case

```
400123DC  E59F30E4  ldr  r3,=0x3F00D000
400123E4  E5935004  ldr  r5,[r3,#4]        ; len  (p2)
400123E8  E5934008  ldr  r4,[r3,#8]        ; entry (p3)
400123EC  E5930000  ldr  r0,[r3]           ; image (p0)
400123F0  E1A01005  mov  r1,r5 ; blx cache-clean(image,len)      (0x4007E840)
400123FC  E1A01005  mov  r1,r5 ; mov r0,r4 ; blx PA(entry)       (0x4007E8CC)
40012454  E5826048  str  r6,[r2,#0x48]     ; DMA src = PA(image)
40012458  E582004C  str  r0,[r2,#0x4C]     ; DMA dst = PA(entry)
4001245C  E582E050  str  lr,[r2,#0x50]     ; len-1, chunked at 0x100000
...
4001249C  E3003B34  movw r3,#0xB34 ; blx r3              ; low-VA service (outside image)
400124A4  E10F3000  mrs  r3,apsr   ; and #0x7F ; msr cpsr_c,r3
400124B0  E3540101  cmp  r4,#0x40000000
400124B4  1A000001  bne  0x400124C0
400124B8  E59F3018  ldr  r3,[pc,#0x18]     ; pool 0x400124D8 = 0x40000200
400124BC  E12FFF33  blx  r3
400124C0  E12FFF34  blx  r4               ; execute the loaded image
400124C4  EAFFFFFE  b    .                 ; never returns
```

The whole image (length = file size) is DMA-copied to the caller-supplied entry address; there
is no section table, no partial copy and no `size−k` source. After the load and before the jump
it calls `0x00000B34` (a low-VA routine outside the image), re-enables IRQ, and, **iff the entry
is `0x40000000`**, calls `loaded_image+0x200` first.

### 2.3 The composition this exposes (new evidence)

`0x40000200` after the copy is the loaded image's own byte 0x200. In the 2.00 APP slice,
`0x40000200` is a 12-word register-init stub ending `EA000041 b 0x40000338`; the same 12 words
are byte-identical in all four APP builds (C2g/C4d). `0x40000338` is T-267's in-image
"backdoor image" loader, whose copy loop copies `[0x40E37C00,0x40E38274)` to
`[0x3F000000,0x3F000674)`.

```
updater boot task 0x4000F1B0
  ├─ memcpy(0x3F000000, device-buffer+0x800, 0x4000)      DIRECT  (device data, §1.4)
  ├─ 0x4001219C: publish {image,len,entry} at 0x3F00D000  DIRECT
  └─ stub 0x400123DC: DMA(image -> PA(entry), len)        DIRECT/DATA FLOW
        ├─ blx 0x00000B34                                 DIRECT (target body UNKNOWN)
        └─ if entry == 0x40000000: blx 0x40000200         DIRECT (absolute literal)
              └─ loaded image's 0x40000200:
                    ... ; b 0x40000338                    DIRECT (all four builds)
                       └─ 0x40000338: bl 0x4000081C -> gate [0x40000AD4]
                          if non-zero: copy [0x40E37C00,0x40E38274) -> [0x3F000000,0x3F000674)
```

Grades: the updater's call to `loaded_image+0x200` is **DIRECT** (absolute pool word
`0x400124D8 = 0x40000200`, the only reference to `0x40000200` in the updater) and the memory it
executes is the DMA destination **DATA FLOW** (`r4 = [0x3F00D008]`, the same register used as
the DMA destination at `0x40012458`). The APP `+0x200 → +0x338` edge is **DIRECT** in all four
builds. What remains **UNKNOWN**: (i) whether the file/record loaded on a real boot is the APP
image, (ii) whether the APP loader's gate `[0x40000AD4]` is non-zero at that moment (it is
derived by `0x4000081C` from `0x3F00000C`/`+0x14..+0x20`; T-267 showed the *post-Linux* head is
zero, but the pre-copy state is unmeasured), and (iii) whether the updater's boot path runs at
all on a normal boot (gated by `0x10001300`, straps and a predecessor-supplied path).

This does **not** contradict T-267's S1n: its census was over the APP slice, where the only
caller of `0x40000200` is the APP's own static stub. The updater adds a second caller with the
same address test. It is, however, a held-code route by which a normal (non-USB) boot could run
the APP's tail copier, and it is the first one identified.

### 2.4 What the updater does **not** do

- No reference anywhere to the APP container offsets (`0x8FE3D20`, `0x9E1C120`, `0x9E1D16A`,
  `0x9E1CA70`), the APP size (`0xE38400`) or the block VA/size (§1.2). There is no APP-specific
  placement, no destination table and no boot-priority rule in the updater.
- No second image-load mechanism: the only DMA-destination producer on the boot path is the
  `boot` argument; the only copy to `0x3F000000` is §1.4.

---

## 3. C3 — the APP container/component header

### 3.1 Header (2.00), raw fields

`[0x00,0x200)` recomputed from the container:

| Offset | Value | Meaning |
|---|---|---|
| `0x10` | `0x09E1D16A` | content end / trailer start |
| `0x14` | `0x000A2C00` | HDR1 |
| `0x18` | `0x000A3C00` | HDR2 |
| `0x1C` | `0x08FE3D20` | APP component start |
| `0x20` | `0x082A3D20` | `firstburn` |
| `0x24` | `0x09E1C120` | HDR3 |
| `0x28` | `0x09E1CA70` | DRAMPAR3V |
| `0x1FC` | `0x03B263C0` | unknown (T-001) |
| `[0x2C,0x1FC)` | all zero | 464 bytes |

There is **no** per-component length, address, entry or section table: the APP extent is
implicit (`[0x1C, 0x24)`), as T-001/T-041 found. A loader therefore cannot read the APP length
from the container; it would need a burn/BootInfo record or the per-build in-image literal.

### 3.2 HDR3, trailer, DRAMPAR3V

- HDR3 (`0x9E1C120`): `"SUNP BURN HDR 3"`, count 21, 21×0x70-byte records. Every record is a
  NUL-terminated path followed by zeros. The single non-zero tail is the historical
  `BPCAP.BIN` artefact: `0x49 0x4E` at record 3 offsets `+0x14/+0x15` (`"IN"`), byte-identical
  in all four versions. No offset, length, checksum or address field exists in any record.
- Trailer (`0x9E1D16A..0x9E1D66A`): the T-001 layout; `+0x120 "0.001.000"`, `+0x134 = T`,
  `+0x150 = T`, `+0x154 = 0x100`; no field names the block.
- DRAMPAR3V (`0x9E1CA70`, 0x6FA B, header `DRAMPAR3V`, `+8 = 0x6F8B0356`) is a **different**
  object from the 0x674 block (different bytes and size); it is a parameter table, not a
  descriptor for the block.
- Forbidden-value scan (aligned u32) over header, HDR1, HDR2, HDR3, DRAMPAR3V and trailer:
  **zero** occurrences of `0x674`, `0x800`, `0x780`, `0xE37C00`, `0x40E37C00`, `0xE38400`,
  `0x40E38400`, `0x3F000674`, `0x3F000000`. The only hits of the APP/HDR3/DRAMPAR3V/`T` values
  are the header pointer slots themselves and the trailer's two self-references.

### 3.3 The APP image has no component header

The 2.00 APP slice begins with the A32 exception-vector table
`EA0003AE EA000089 EA000090 EA00009B EA0000A6 EA0000B2 EA000620 E24EE004`; there is no
container magic, length or section table at its start. The block is inside the image at
`0xE37C00`, i.e. at the start of the image's declared BSS (`[0x40000B1C]=0x00E37C00`,
`[0x40000B2C]=0x00E68858`), and the loader zero-fills it after copying (§4.2).

**C3 verdict:** FAIL as stated — no descriptor exists. This is itself decision-relevant: a
loader that wanted to place the block would need a per-build constant, and the only per-build
constant is *inside* the image it is loading (APP `+0x7D0`), which it cannot know before loading.

---

## 4. C4 — version consistency (`-0x800` vs `-0x780`)

### 4.1 Block placement (recomputed mechanically, not copied)

The 2.00 block bytes occur exactly once in each container:

| Version | APP start (`0x1C`) | HDR3 (`0x24`) | component length | block offset | HDR3 − block |
|---|---|---|---|---|---|
| 1.01 | `0x08D43D20` | `0x09ABBF20` | `0x0D78200` | `0x0D77A00` | `0x800` |
| 1.20 | `0x08EA3D20` | `0x09C23320` | `0x0D7F600` | `0x0D7EE80` | **`0x780`** |
| 1.30 | `0x08E83D20` | `0x09C0B920` | `0x0D87C00` | `0x0D87400` | `0x800` |
| 2.00 | `0x08FE3D20` | `0x09E1C120` | `0x0E38400` | `0x0E37C00` | `0x800` |

### 4.2 The copy routine exists in every build and carries its own source constant

The copy loop at APP `[+0x5F0,+0x640)` (T-267's `0x400005F0..0x4000063C`, 20 words) is
**byte-identical** in all four components. The loader entry words at `+0x338..+0x34B` and the
`+0x200` stub are identical too. The only changing loader-side pool words are the copy source
`+0x7D0` and its block-component-offset `+0x1FF` marker `+0x7A8`:

| Version | `+0x7A4` | `+0x7A8` (block off + 0x1FF) | `+0x7AC` | `+0x7D0` (source) | `+0x7D4` |
|---|---|---|---|---|---|
| 1.01 | `0x3F000674` | `0x00D77BFF` | `0x3F000000` | `0x40D77A00` | `0x00000B34` |
| 1.20 | `0x3F000674` | `0x00D7F07F` | `0x3F000000` | `0x40D7EE80` | `0x00000B34` |
| 1.30 | `0x3F000674` | `0x00D875FF` | `0x3F000000` | `0x40D87400` | `0x00000B34` |
| 2.00 | `0x3F000674` | `0x00E37DFF` | `0x3F000000` | `0x40E37C00` | `0x00000B34` |

So the `1.20` `-0x780` placement is **exactly explained** by that build's own literal: the APP
image's loader copies from the VA where its build placed the block. No loader-side rule is
needed or present; a generic loader using a fixed `0x40E37C00` would fail on 1.20 (its block is
at `0x40D7EE80`), and one using `size−0x800` would need the image length, which the container
does not carry (C3) and the updater never computes (§1.2). This is a build-layout fact, not a
change in mechanism.

---

## 5. Alternatives considered

| Alternative | Assessment |
|---|---|
| **(A) A loader copies the APP tail** | **Refuted in the updater** (§1): no image-tail constant, no size-derived arithmetic, one fixed 16 KB device-buffer staging copy. No other held first-stage loader is identified; the zImage and SquashFS payloads are compressed (their decompressed code is not held), and the boot ROM is unheld. |
| **(B) The updater's device-read staging is the writer** | **Viable for the bytes, not a tail copy.** `0x4000F200` copies `0x4000` B of device-`#1` data to `0x3F000000` on any card/raw boot. Content of `op 0xA` is UNKNOWN; if the device delivers the block at buffer `+0x800`, this writes it. It explains residency without any held component carrying the bytes, and it is the leading non-APP candidate. Its length (`0x4000`, not `0x674`) and fixed buffer offset are why it is not a "trailing block copy". |
| **(C) The updater loads the APP and the APP's own copier runs** | **Mechanism DIRECT, execution UNKNOWN.** Stub `0x400124B0` → `loaded_image+0x200` → `b 0x40000338` → copy, in all four builds. Requires (i) the loaded file to be the APP, (ii) the loader gate `[0x40000AD4] ≠ 0` — on this route the gate's input words are the device-read staging bytes (§9), not a known DRAM descriptor, and (iii) the updater's card/raw boot path to run. |
| **(D) A header-described section is placed by a loader** | Refuted (§3): no size/address/section field anywhere in header, HDR3, trailer or DRAMPAR3V; the APP has no header. |
| **(E) SRAM retention from an earlier update/recovery session** | Not addressed here; unchanged from T-267. |

**Why (C) matters for T-267:** it is the first held-code, non-USB route into the APP's
`0x40000338` copier. It does not establish normal-boot execution; it identifies the gate and
the input identity as the only remaining static unknowns.

---

## 6. Function index (this task's evidence)

| Address | Extent | Tentative role | Evidence | Confidence | Xrefs |
|---|---|---|---|---|---|
| `0x4000F1B0` | `..0x4000F26C` | `boot` task: stage device block, call helper | `0xF1F0..0xF200` copy; `0xF234..0xF248` args | HIGH (mechanics) | 2 pool refs (`0x4000FB88`, `0x4000FBA0`) |
| `0x4000F270` | `..0x4000FBE8` | card/raw boot: open/size/read/task | `0xF274/78` default `0x40000000`; `0xF5FC..0xFA68` read | HIGH (mechanics), PROVISIONAL (role) | boot decision + monitor |
| `0x40009D84` | `..0x40009DDF` | monitor `boot` handler | `0xE3A04101` default addr; `b 0x4000F270` | HIGH | command node `0x4009D718` |
| `0x4001219C` | `..0x400123B8` | stub loader: descriptor + handoff | `0x1233C..0x12354`; stub copy `0x122C4..0x122FC` | HIGH | 2 |
| `0x400123DC` | `..0x400124DC` | stub: DMA image→entry, `0xB34`, special case | `0x12454/58/5C`, `0x1249C..124C0` | HIGH | 1 (`0x400123B8`) |
| `0x400881B4` | `..0x400881D0` | byte memcpy `(dst,src,len)` | `ldrb/strb` loop | HIGH | 543 helper calls in census |
| `0x40088230` | `..0x40088248` | byte memset `(dst,val,len)` | `strb [r3],#1` loop | HIGH | same |
| `0x40068ED0` | → `0x40068E44` | DMA mem-op `{dst,src,len,flags}` | desc programmer `0x40068504` | MED-HIGH | T-072 |
| `0x4000125C` | `..0x4000138C` | startup task: DRAMPAR3 restore | `0x12C0..0x1358` | HIGH (mechanics) | startup chain |
| `0x4000B680` | `..0x4000B6C4` | file-header read into `0x3F000200` (0x200 B) | `0xB6A8` memset, `0xB6B8` vfsRead | MEDIUM (role PROVISIONAL) | — |
| `0x40011D60` | region | USB vendor staging to `0x3F000200` | `0x11D80..0x11D9C` | HIGH (mechanics) | T-072 §4 |
| `0x40013820` | region | ISP staging to `0x3F000200` | `0x13848..0x13864` | PROVISIONAL (role) | — |
| `0x40073474` | `..0x400734A8` | clock-register RMW (mask argument) | `and`/`orr` → `[0x10004000+0x48]` | MEDIUM | `0x4006DEC8`, `0x40070CA0` |
| `0x40073734` | region | clock-register RMW | `[0x10000180]` RMW | MEDIUM | `0x40071DB8` |
| `0x4007EBDC` | region | cache/DMA range clamp | `cmp #0x3F000000; movlo` | MEDIUM | — |
| `0x40081F00`/`0x40081F70` | region | cache-maintenance range guards | `cmp #0x3F000000; bxlo lr` | HIGH (mechanics) | — |

---

## 7. Scoped negatives and blind spots

1. **A32 scope.** The census decodes A32/LE (the image's own vectors, MPIDR/VBAR words and
   30,126 direct branches, T-072 §0.2). A bounded Thumb-2 MOVW/MOVT pair scan found no window
   value, but a computed Thumb region reached by interworking is not excluded.
2. **Computed addresses.** The census enumerates rotated immediates, A32/Thumb MOVW/MOVT pairs,
   LDR-literal values and raw aligned words. A window address built by multi-instruction
   arithmetic from non-window constants (e.g. `sub rX,rY,#0x01000000`; 36 such immediates
   exist) is not enumerated. One such site (`0x4007F558 sub r3,r3,#0x3F0000`) is a
   caller-supplied GIC-base RMW (`[r3,#0x420..0x8d8]`), not a RAM write.
3. **Opaque bases and callees.** 504 of 543 helper calls have no statically resolved
   destination; a destination passed through memory or returned by a callee is not resolved.
   The forward walk does not follow loop back-edges (83 dropped) and normalises values outside
   a ±0x2000 band around the window to "opaque"; a loop that only writes the window on a later
   iteration is not enumerated (the first body pass is).
4. **DMA / other bus masters.** The address-register writers are the stub (dst = runtime entry)
   and the mem-op engine (dst = call argument); no `dma_memop` call resolves to the window.
   A computed descriptor written by another bus master is not excluded.
5. **Other held components.** The zImage is a compressed kernel (gzip member at `+0x3193`); its
   decompressed kernel is not held and cannot be searched for copy code. The SquashFS is
   compressed; its files were not extracted or inspected. Neither is shown to load the APP.
   `FPUPDATE.DAT` `firstburn`/HDR1/HDR2 contain no code.
6. **The boot ROM is not held.** It is the only remaining pre-APP stage that could carry or
   fetch the block. With the ROM unheld, "no held loader copies it" is the strongest static
   statement; "nothing copies it" is not claimed.
7. **Execution.** Nothing here shows that the updater's card/raw boot path runs on a given unit,
   that the loaded file is the APP, or that the APP loader's gate passes.

---

## 8. Reproduction, corrections, proposed grades

```
python3 -I scripts/disassembly/t275_loader_copy.py            # 56 checks, 0 failed, rc 0
python3 -I scripts/disassembly/t275_loader_copy.py --summary  # one line per check
```

- Script SHA-256 `93befa50803f794b1d15b63fa51485594c8bcc1b3de1799718948f6486c703fd`.
- Two consecutive `--summary` runs byte-identical, SHA-256 `212b537c152b41e7faa2c0d094227c90a30fd7d37482809761d926df17d2ac64`.
- Inputs are hash-gated before decoding; a wrong pin raises `xhalf.ArtifactError` (demonstrated
  in-script). The four containers are read in place, one at a time; nothing is written or
  extracted.
- Sensitivity controls: mutating the `0x3F000000` immediate removes that materialisation;
  nop-ing the `0x4000F200` call removes the sole `0x3F000000` destination; the A32 and Thumb
  pair matchers detect synthetic `0x3F000000` pairs; the exact word at all 12 materialisations
  is asserted (C1a2); the DMA direction is re-derived from the engine's own descriptor
  programmer (C2h); the single `0x40000200` reference is asserted (C2f2); the trailer's
  self-references and format string are asserted (C3d2); the fail-closed gate is exercised with
  a wrong pin.

**Corrections made in this task's own work (fixed before handoff):** (i) the first
rotated-immediate decoder used bit 24 as the MOVW/MOVT discriminator, which wrongly excluded
`mov`/`cmp`-class opcodes and missed the two conditional materialisations `0x4000F21C` and
`0x4007EBE0`; the corrected decoder matches the exact bits 27:20 MOVW/MOVT pattern and the
census went 10 → 12. (ii) The first forward walk used Capstone register enums as 0–15 indices
(no hits) and then, after that fix, followed loop back-edges and exploded to the 400,000-step
cap; it now normalises values outside a window band and does not follow back-edges, converging
in 2,343 steps. (iii) The first `0x674` search used Capstone's linear decode and produced a
false hit at `0x4009A4B0` (a data word); the census now uses only raw encodings plus aligned
words. (iv) One checked branch word in the DRAMPAR3 restore was a guess (`0x40001318+4`) and
was replaced by the verified `0x40001324 → 0x40088178`.

**Proposed canonical wording for the lead (not applied):**

> **T275-C1:** In the held first stage (`updater_0x000200-0x0A2C00.bin`, SHA `4bdcdb06…`), no
> instruction materialises the block size, the block VA, the APP size or any APP container
> offset, and exactly one copy/memset call has destination `0x3F000000`:
> `0x4000F200 memcpy(0x3F000000, [0x400A2CB8+4]+0x800, 0x4000)`, source a device-read buffer
> (`op 0xA`), length and buffer offset fixed. **The updater does not copy the APP image's
> trailing block.** (Scoped: A32; no computed multi-instruction addresses; boot ROM unheld.)
> **T275-C2:** The updater's only image-load path reads a whole file to a caller-supplied entry
> address (default `0x40000000`) and, for that address, calls `loaded_image+0x200` before the
> jump; all four APP builds' `+0x200` stub branches to `0x40000338`, the in-image copier of
> `[end−0x800, +0x674) → 0x3F000000`. This is a held-code route to the copier; file identity
> and the gate's pre-copy SRAM state are UNKNOWN. **T275-C3:** no container/header field
> describes the block. **T275-C4:** the four builds carry identical copy code and a per-build
> source literal at APP `+0x7D0`; this explains 1.20's `-0x780`.

---

## 9. Single best next experiment

**Static, offline (cheap, decisive for candidate (C)):** resolve the *pre-call* value of the
APP loader gate `[0x40000AD4]` for the updater-boot case. The ordering is fixed by the code:
the 0x4000-byte staging copy is in the task entry (`0x4000F200`), the `+0x200` call is after the
stub's DMA (`0x400124BC`), both in the same thread. Consequently the gate's source words
`0x3F00000C`/`+0x14..+0x20` (read by `0x4000081C`) are the **device-read staging bytes** at
offsets 0xC/0x14..0x20, not a pre-existing DRAM descriptor — unless device `#1`'s `op 0xA`
itself delivers that descriptor there (or the read returns less than 0x20 bytes, in which case
the words are residual malloc content). The next static step is therefore to model `op 0xA`'s
delivered block layout; the decisive runtime read is the same address pair on a unit booted
through the updater.

**Runtime (decisive, owner-gated, not authorised here):** a read-only bounded read of
`[0x3F000000,0x3F000674)` on a cold boot vs after booting the updater from a card, plus the
T-267 residency differential, would separate the updater-staging writer from the APP-copier
writer.

**Do not** re-run the APP slice census; T-267/T-270 cover it.

---

## 10. Handoff (for the research lead)

- **Result/grade per check:** C1 **FAIL as stated** (scoped negative: no held loader copies the
  APP tail; one fixed 16 KB device-buffer staging copy is the only `0x3F000000` copy, and it is
  the named alternative source of the bytes); C2 **PASS** for the load-path description, with
  the new **DIRECT** composition `stub → loaded_image+0x200 → APP 0x40000338` graded as a
  mechanism and its execution UNKNOWN; C3 **FAIL** (no descriptor); C4 **PASS** (per-build
  in-image source literal explains `-0x780`).
- **New evidence:** the 12-materialisation census and the single `0x3F000000` copier's source
  chain (malloc `0x10000` + device `op 0xA` at `+0x800`, len `-1`); the 13 window stores and 7
  helper-destination calls; the updater stub's absolute call to `loaded_image+0x200` after a
  DMA to the same entry address; the 12-word `+0x200` stub and `b 0x40000338` in all four APP
  builds; the per-build copy-source literals (`0x40D77A00`/`0x40D7EE80`/`0x40D87400`/
  `0x40E37C00`); the container/HDR3/trailer negative.
- **Remaining uncertainty:** the boot ROM; device-`#1` `op 0xA` content and destination; whether
  the updater boots the APP image on a real unit (`0x10001300`/strap/path inputs); the APP
  loader gate's pre-copy SRAM state; Thumb/computed addresses and DMA engines.
- **Reproducible artifacts:** this report and `scripts/disassembly/t275_loader_copy.py` (56
  checks, hashes above). Nothing promoted; no Linear/Notion write; no device interaction; no
  extraction; the legacy repository was not read.
- **Failures/corrections (mine, §8):** the bit-24 MOVW discriminator, the walk's register
  indexing/state explosion, the data-decoded-as-code `0x674` false positive, and one guessed
  branch word — all fixed before handoff; no other agent's file was touched.
- **Single best next experiment:** resolve the APP loader gate's pre-copy input for the
  updater-boot case (§9), then the owner-gated cold-vs-warm bounded read.

---

**Validation addendum (lead, 2026-12-02, after T-277 — PASS, V1–V6 re-derive; no grade
changes; `research/validation/T-273`-style citation-precision amendments only;
`research/validation/T-277.md` + `tests/t277-loader-copy-validation.py` @ `d24e4fb`,
56/56, re-run by the lead):**

1. **The stub's bytes are sourced from `0x400123DC` but executed from the `bufA` copy**
   (`0x400123B8` src, the `0x800` copy, `blx r6`) — cite both.
2. `0x4000F1B0` has **one** pool reference (`0x4000FBA0`), not two.
3. `0x400009C4` is the function start (callers `0x4000097C`/`0x400009A0`/`0x40001084`/
   `0x40009DDC`).
4. The pair-census counts **1892/4 include the PC sites** (this script's 1891/2 exclude them).
5. The malloc length is **`align(size, 0x200)`**; the helper-unresolved 503-vs-504 difference
   is the non-window `0x40036544` lookback row.
6. `0x4009A4B0`'s capstone decode is **`strbtvc … #-0x674`** (the "tFat" data word decoded as
   a trap), not `mov`.

Also recorded from the validator: the boot default `E3A04101` sits at `0x40009D98` with
`03A01101` at `0x4000F278`; the scalar publish at `0x3F00D000`; the exact gate words; the
backward-exhaustive store proof (≡ the banded 2,343 ≡ the exact 2,442 walk); the
register-offset negative (0/747 window-base); the DMA-helper negative (21 calls, 0 window);
and the wider-span pair negatives — all in the T-277 report.

