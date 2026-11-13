# T-068 — Host/device protocol reconciliation: FRM 0x04F7 / 0x04F1 vs X half 2.00 APP handlers

**Task:** T-068 (fresh session; bounded to the 0x04F7/0x04F1 pair and the already-mapped
device handler).
**Mode:** offline, read-only static analysis. No execution/emulation (host or firmware), no
USB/device interaction, no payload construction, no extraction. `firmware/original/` untouched.
**Independence:** T-067 (`research/validation/T-067-frm-host.md`) is sealed and governs the host
side. T-045/T-046 device claims were re-read and re-checked from instructions, not trusted.
`firmware/extracted/` was opened `rb` only.

## 0. Inputs, provenance, method

| Item | Value | Verified |
|---|---|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed, matches |
| Host evidence | T-067 (sealed): Claim A/B/C PASS with its stated qualifications | read, binding |
| Device interpretations checked | T-045 §2/§5.1–5.2 and T-046 §1 T045-5, §5 item 4 | read, re-derived |
| Tools | Python 3, Capstone 5.0.7 as disassembler; hand word arithmetic for all cited operands | `scripts/disassembly/t068_reconcile.py` exit 0, 138/138 |
| Mapping | `f = VA − 0x40000000`, `orig(APP) = f + 0x8FE3D20`. VA is the **PROVISIONAL** T-042 link mapping, not a physical map | assumption stated |

All ranges below are end-exclusive `[start,end)`; a range includes every claimed instruction word
and excludes the next byte. Instruction words are little-endian A32.

**Method note.** Every operand named below was checked against the raw word (shift amount, base
register, immediate offset, PC-relative literal target/value, B/BL target). Capstone was used only
to enumerate; the cited decisions are word-level and asserted in the harness. No decompiler and no
REA pass were used, so no decompiler naming is inherited.

## 1. Minimal device control-flow context (only what the pair needs)

The APP USB request handler is the function at `0x401E1280`. Its prologue reads the state byte at
`0x40D79B21` and indexes a 7-entry table with `state−2`:

```
0x401E1284 E59F3D74  ldr r3,[pc,#0xd74]   ; -> slot 0x401E2000 = 0x40D79B21
0x401E128C E5D32000  ldrb r2,[r3]         ; r2 = state byte
0x401E1294 E2422002  sub r2,r2,#2
0x401E1298 E3520006  cmp r2,#6
0x401E129C 979FF102  ldrls pc,[pc,r2,lsl#2]  ; table base 0x401E12A4
0x401E12A0 EA00034F  b 0x401E1FE4            ; state outside 2..8 -> error
```

Table `[0x401E12A4,0x401E12C0)`: `0x401E12C0, 0x401E19C4, 0x401E1F28, 0x401E1F28,
0x401E1F40, 0x401E1FF8, 0x401E1FF8` for states 2,3,4,5,6,7,8.

* **State 3 → `0x401E19C4`** is the handler that dispatches the 0xFD family.
* **State 6 → `0x401E1F40`** is the loader handoff block. `0x401E1F40` occurs exactly once as a
  32-bit word in the slice (the table word at `0x401E12B4`); a whole-slice scan finds **no direct
  B/BL word** targeting it. Entered via the table (computed targets/other modes are blind spots).

Header parse in state 2 `[0x401E12C0,0x401E1378)`: bytes 0..7 are read and stored to
`+0x0D, +0x0E, +0x10, +0x12, +0x14` (`strb r4,[r7,#0xd]` `0x401E1358`;
`strb r6,[r7,#0xe]` `0x401E1360`; `strh sl,[r7,#0x10]` `0x401E1364`;
`strh r5,[r7,#0x12]` `0x401E1368`; `strh r8,[r7,#0x14]` `0x401E136C`).
The two u16s at `+0x10`/`+0x12` are formed LE as `b2|b3<<8` and `b4|b5<<8`; `+0x14` is `b6|b7<<8`.
This is structurally a standard 8-byte USB setup packet (`bmRequestType, bRequest, wValue, wIndex,
wLength`), **but the host→device transport placement of those fields is not established** (T-067:
driver-struct byte offsets for Request/Index/Length are INCONCLUSIVE; the device USB core is outside
the inspected windows). Numeric values agreeing is not the same as the bytes arriving in those
positions.

State 2 arms state 3 only on one path:

```
0x401E17C8 E3580000  cmp r8,#0        ; r8 = header bytes 6..7 (the u16 stored at +0x14)
0x401E17CC 1A000074  bne 0x401E19A4
...
0x401E19A4 E59F3654  ldr r3,[pc,#0x654] ; -> 0x40D79B21
0x401E19A8 E3A02003  mov r2,#3
0x401E19B0 E5C32000  strb r2,[r3]       ; state <- 3
0x401E19B8 E1A01004  mov r1,r4
0x401E19BC E1A02008  mov r2,r8
0x401E19C0 EAFFFFB2  b 0x401E1890       ; -> blx 0x401E0EA0 (op=1, header, len)
```

`0x401E19A4` has exactly one direct predecessor (`0x401E17CC`) in `[0x401E1200,0x401E2100)`.
So the state-3 handler runs on a dispatcher entry whose state byte is 3; state 3 is armed when the
state-2 parser sees the header u16 at bytes 6..7 nonzero. Whether the first invocation of
`0x401E0EA0` completes the data stage before the next dispatcher entry is **UNKNOWN** (outside the
windows). On the state-3 return path the tail at `0x401E1F18` resets state 3→2 (`cmp #3`,
`mov r2,#2`, `strb` at `0x401E1F28/1F2C`), so state 3 is transient.

State-3 entry `[0x401E19C4,0x401E1A40)` loads the stored request:

```
0x401E19C8 E5D5100E  ldrb r1,[r5,#0xe]   ; dispatch byte
0x401E19D4 E1D561B2  ldrh r6,[r5,#0x12]  ; index word
0x401E19DC E5954000  ldr r4,[r5]         ; data-stage buffer [struct+0]
...
0x401E1A34 E35100FD  cmp r1,#0xfd
0x401E1A38 1A00010A  bne 0x401E1E68
0x401E1A3C EA00002F  b 0x401E1B00       ; 0xFD family
```

`r4` is the data-stage buffer allocated in state 2 (`mov r0,#0x80000` at `0x401E1308`,
`blx` at `0x401E1310`, `str r0,[r7]` at `0x401E1318`). How the USB core fills it is outside the
investigated windows.

## 2. Comparison A — 0x04F7 device consumption

### 2.1 Mapping evidence

Early-store block `[0x401E1B00,0x401E1B48)` (r5 = `0x40FD0D50`, r4 = data-stage buffer):

| VA | word | instruction | effect |
|---|---|---|---|
| `0x401E1B00` | `E2463E4F` | `sub r3,r6,#0x4f0` | r3 = index−0x4F0 |
| `0x401E1B04` | `E2433004` | `sub r3,r3,#4` | r3 = index−0x4F4 |
| `0x401E1B08` | `E3530001` | `cmp r3,#1` | skip iff index ∈ {0x4F4,0x4F5} |
| `0x401E1B0C` | `93A05000` | `movls r5,#0` | (skip path) |
| `0x401E1B10` | `9A00000D` | `bls 0x401E1B4C` | — |
| `0x401E1B14` | `E59F757C` | `ldr r7,=0x4002116C` | LE unaligned u32 reader |
| `0x401E1B18/1B1C` | `E1A00004` / `E12FFF37` | `mov r0,r4` / `blx r7` | r0 = u32(payload+0) |
| `0x401E1B20` | `E5850028` | `str r0,[r5,#0x28]` | payload[0] → `+0x28` |
| `0x401E1B24/1B28` | `E2840004` / `E12FFF37` | `add r0,r4,#4` / `blx r7` | r0 = u32(payload+4) |
| `0x401E1B30` | `E585002C` | `str r0,[r5,#0x2c]` | payload[4] → `+0x2c` |
| `0x401E1B38/1B3C/1B40` | `E59F34F0` / `E59F0558` / `E12FFF33` | loads `0x40004064`, `0x40B1765E`, `blx` | log call, r1=`+0x28`, r2=payload[4] |

`0x4002116C` is a genuine little-endian unaligned 32-bit reader: `bic r2,r0,#3`;
if `r0&3 != 0`, it combines `[r2] >> (8·off)` with `[r2+4] << (32−8·off)` (`0x4002116C`–`0x40021190`).
The harness simulates it for byte offsets 0–3 and rejects the big-endian oracle.

The log format string at `0x40B1765E` is **`"dramFWUpDnAddr: 0x%x, size:%d\n"`**. The call passes
r1 = `[struct+0x28]` (`0x401E1B2C`) and r2 = payload[4] (`0x401E1B34`). This is direct in-image
corroboration that `+0x28` is a DRAM firmware address and `+0x2c` is a size — not a decompiler name.
(String bytes are evidence; the role is still graded from the adjacent argument flow.)

0x4F7 branch `[0x401E1D20,0x401E1DA0)` (selected by sub-dispatch table; the state store is the next word at `[0x401E1DA0,0x401E1DA4)`):

```
0x401E1B4C E2466E4F  sub r6,r6,#0x4f0
0x401E1B50 E2466001  sub r6,r6,#1          ; r6 = index-0x4F1
0x401E1B54 E3560006  cmp r6,#6
0x401E1B58 979FF106  ldrls pc,[pc,r6,lsl#2] ; base 0x401E1B60
table [0x401E1B60,0x401E1B7C): 0x401E1B7C,0x401E1BA0,0x401E1BB4,0x401E1CA8,
                                0x401E1CE4,0x401E1DA8,0x401E1D20  (0x4F1..0x4F7)
```

In the 0x4F7 branch:

```
0x401E1D20..1D5C  three calls blx 0x40058EF8 with r0=0,1,2 and r1=r2=r3=0
0x401E1D60 E2840008  add r0,r4,#8            ; payload+8
0x401E1D64 E59F332C  ldr r3,=0x4002116C
0x401E1D68 E12FFF33  blx r3                   ; r0 = u32(payload+8)
0x401E1D6C E59F4290  ldr r4,=0x40FD0D50
0x401E1D74 E584003C  str r0,[r4,#0x3c]       ; payload[8] -> +0x3c
0x401E1D78/1D7C/1D80 loads 0x40004064, 0x40B176AD, blx  ; "boot Addr = %x\n"
0x401E1D84 E594202C  ldr r2,[r4,#0x2c]
0x401E1D88 E3A00003  mov r0,#3
0x401E1D8C E1A01005  mov r1,r5                ; r5 = +0x28 (pispBuf)
0x401E1D90 E59F32E4  ldr r3,=0x401E0EA0
0x401E1D94 E12FFF33  blx r3                   ; 0x401E0EA0(op=3, pispBuf, size)
0x401E1D98 E3A02006  mov r2,#6
0x401E1DA0 E5C32000  strb r2,[r3]             ; state <- 6
```

The boot-address log string at `0x40B176AD` is **`"boot Addr = %x\n"`**, with r1 = payload[8]
(`0x401E1D70`) immediately before `str r0,[r4,#0x3c]`. Direct corroboration that `+0x3c` is the
boot/destination address.

State-6 block `[0x401E1F40,0x401E1FDC)` (+ the call word at `0x401E1FDC`):

```
0x401E1F58 E594303C  ldr r3,[r4,#0x3c]
0x401E1F60 E3530000  cmp r3,#0
0x401E1F64 059F3098  ldreq r3,=0x40FD0D50
0x401E1F68 03A02101  moveq r2,#0x40000000
0x401E1F6C 0583203C  streq r2,[r3,#0x3c]   ; 0 -> default 0x40000000
0x401E1F70 E59F3164  ldr r3,=0x40021C7C
0x401E1F74 E12FFF33  blx r3                 ; getter(1) -> device object
0x401E1F7C E5903060  ldr r3,[r0,#0x60]      ; method slot
0x401E1F80 E5941020  ldr r1,[r4,#0x20]      ; buffer base (+0x20, allocated by 0x70)
0x401E1F84 E3A0000A  mov r0,#0xa
0x401E1F88 E2811B02  add r1,r1,#0x800
0x401E1F8C E3E02000  mvn r2,#0
0x401E1F90 E12FFF33  blx r3                 ; read to base+0x800, method UNKNOWN
0x401E1FA8..1FBC     memcpy(0x3F000000, base+0x800, 0x4000)
0x401E1FC8 E5940028  ldr r0,[r4,#0x28]      ; source
0x401E1FCC E5941020  ldr r1,[r4,#0x20]      ; loader buffer base
0x401E1FD0 E594202C  ldr r2,[r4,#0x2c]      ; length
0x401E1FD4 E594303C  ldr r3,[r4,#0x3c]      ; destination
0x401E1FD8 E59FC104  ldr ip,=0x401EB1EC
0x401E1FDC E12FFF3C  blx ip                 ; loader wrapper
```

`FUN_401EB1EC` (T-045 range `[0x401EB1EC,0x401EB39C)`) maps `r8=r0(source), r6=r1(base),
r5=r2(length), r7=r3(destination)` (`0x401EB1F0/1F8/204/208`), rounds an odd length up
(`0x401EB378`), and writes the `0x3F00D000` handoff: `[+0]=r8` (`0x401EB37C`), `[+4]=r5`
(`0x401EB380`), `[+8]=r7` (`0x401EB384`). The loader stub `0x401ED070` reads `[+4]` as length
(`0x401ED078`), `[+8]` as destination (`0x401ED07C`), `[+0]` as source (`0x401ED080`), programs
DMA `0x48/0x4C/0x50` with `len−1` (`0x401ED0E4/0F0`), and `blx r4` (`0x401ED154`). So `+0x2c` is a
**byte count** (even-rounded), not merely "size-related".

### 2.2 Guards that must hold for the 0x04F7 mapping

1. Dispatcher state byte must be **3** at entry (table index 1 → `0x401E19C4`).
   State 3 is written only at `0x401E19B0` in this region, reached from `0x401E17CC`, which requires
   the state-2 parser to take the `bge` path (`0x401E1374`, header byte 0 bit7 clear) and the u16
   from header bytes 6..7 to be **nonzero** (`0x401E17C8`). The standard-USB interpretation of byte 0
   as `bmRequestType` is structural; the host transport is UNKNOWN.
2. Stored dispatch byte `+0x0E` must equal **0xFD** (`0x401E1A34/A38/A3C`).
3. Stored index `+0x12` must be in **0x4F1..0x4F7** (`0x401E1B4C–1B58`); `0x4F7` → table[6] =
   `0x401E1D20`.
4. Early stores run iff index ∉ {0x4F4,0x4F5}. `0x4F7` satisfies this; the guard is
   `r3 = index−0x4F4; r3 <= 1` unsigned (`0x401E1B00–1B10`).
   Note: the early stores are **not** gated by the 0x4F1..0x4F7 range, only by the 0x4F4/0x4F5
   exclusion — a 0xFD request with e.g. index 0x4F0 also writes `+0x28/+0x2c` before the
   sub-dispatch default (`0x401E1DA8`).
5. For the mapping to be *applied*, only 1–4 are needed. For a plausible **successful handoff**,
   additionally: `+0x20` must be a valid `0x10000` allocation (made by the 0x70 handler, not here);
   the state-6 block must be entered (state byte 6); `+0x3c == 0` is replaced by `0x40000000`
   (`0x401E1F64–1F6C`); the device getter `0x40021C7C(1)` must return an object with a valid
   `[+0x60]` (UNKNOWN); the device read must return 0.
6. Path-dependent mapping (checked, not conflated): 0x4F4 (`0x401E1CA8`) and 0x4F5 (`0x401E1CE4`)
   skip the early stores and write the same fields **swapped** (`+0x2c=payload[0]` at
   `0x401E1CB8/1CF4`, `+0x28=payload[4]` at `0x401E1CCC/1D08`); 0x4F1 overwrites `+0x2c`
   (§3). `+0x3c` is written by the 0x4F7 branch only.

### 2.3 Verdict A

**PASS (device-side field mapping).** The device reads LE u32s at payload offsets 0, 4, 8 and lands
them at struct `+0x28` (DRAM firmware address), `+0x2c` (byte size), `+0x3c` (boot address); those
fields flow to handoff `[0]=source, [4]=length, [8]=destination`. The host's 12-byte, 3×LE-u32
layout is **structurally compatible** with that consumption: exactly three words, at 0/4/8, with no
other required field.

**INCONCLUSIVE (command exchange).** Nothing here proves the host's `Request=0xFD`/`Index=0x04F7`
bytes are placed in device header `+0x0E/+0x12`, that the 12-byte data stage is delivered, or that
the device accepts the command. Those are transport/runtime edges, not packet-shape edges.

## 3. Comparison B — 0x04F1 device consumption

### 3.1 The consume site and the shift

Sub-dispatch index 0 (`0x4F1`) selects `0x401E1B7C`. Window `[0x401E1B7C,0x401E1B9C)` plus the branch word `[0x401E1B9C,0x401E1BA0)`:

```
0x401E1B7C E59F3514  ldr r3,=0x4002116C   ; slot 0x401E2098, value verified
0x401E1B80 E284000C  add r0,r4,#0xc       ; payload+12
0x401E1B84 E12FFF33  blx r3               ; r0 = u32(payload+12)
0x401E1B88 E59F3474  ldr r3,=0x40FD0D50   ; slot 0x401E2004
0x401E1B8C E1A02400  lsl r2,r0,#8         ; << 8
0x401E1B90 E583202C  str r2,[r3,#0x2c]    ; size field
0x401E1B94 E3A00003  mov r0,#3
0x401E1B98 E1A01005  mov r1,r5            ; r5 = +0x28 (payload[0])
0x401E1B9C EA00007B  b 0x401E1D90         ; blx 0x401E0EA0(op=3, pispBuf, size)
```

Mechanical checks: the `lsl` word `E1A02400` has `Rd=2`, `Rm=0`, shift amount
`(word>>7)&0x1F = 8`; the shift is not #7 or #9 (negative controls in the harness). The add
immediate is 12, not 8 or 16. The store is to `+0x2c` and nothing else in this window is stored.

The 0x4F1 path also runs the §2.1 early stores first, because 0x4F1 ∉ {0x4F4,0x4F5}: `+0x28 =
payload[0]` (`0x401E1B20`) and `+0x2c = payload[4]` (`0x401E1B30`), then 0x401E1B90 **overwrites**
`+0x2c` with `payload[12]<<8`. The log at `0x401E1B40` prints `payload[4]` as "size" **before** the
overwrite, so that log line is misleading for 0x4F1. `+0x3c` is not read or written by the 0x4F1
case, so it retains the prior value (e.g. from an earlier 0x4F7) or 0, which state 6 then defaults
to `0x40000000`. The three `0x40058EF8` setup calls at `0x401E1D20–1D5C` are **not** executed on
the 0x4F1 path; both paths converge at `0x401E1D90` and set state 6 at `0x401E1DA0`.

### 3.2 Is `payload[12]<<8` a transfer size?

Yes, as a **byte size**, in two places that are visible:

1. `+0x2c` is the loader copy length: `0x401E1FD0` loads it into `r2`, `FUN_401EB1EC` maps it to
   `handoff[4]`, and the stub uses `handoff[4]` as the DMA length (`0x401ED078`, `0x401ED0E4/0F0`).
2. The same value is passed as `r2` to `0x401E0EA0(op=3, pispBuf, size)` at `0x401E1B9C→0x401E1D90`.

It is **not** shown to bound the USB bulk receive itself: no USB endpoint/transfer-length register
or call is in the inspected windows. `0x401E0EA0`'s body is outside the bounded scope and is
UNKNOWN. So "transfer size" is established as the loader/queue byte length, not as a proven USB
receive length.

### 3.3 Correspondence with the host count

With shipped `USB_CAM5000.ini` (`BULK_ISP_SIZE=256`), T-067 gives host
`count = ceil(filesize/256)` and bulk total `256·count`. The device computes `count<<8 = 256·count`.
**Exact match.** The host's padding to `count·256` bytes (T-067 §4.5) is the same length the loader
will copy.

With the **code default** `BULK_ISP_SIZE=255` (missing INI key), the host uses
`count = ceil(filesize/255)` and transfers `255·count`, while the device still hardcodes `<<8` and
expects/copies `256·count` — i.e. `count` bytes more than the host sent (≈0.39 %). The device has
**no configuration read** in the 0x4F1 handler; the shift is an immediate. So the correspondence is
**conditional on the shipped 256 unit**. A non-256 unit makes the device's length exceed the host's
bulk total; the harness asserts this mismatch for sizes 1/255/256/257/510.

A related host/device asymmetry: the host's 16-byte packet has three caller words at 0/4/8 plus the
count at 12. The device 0x4F1 path consumes `payload[0]` (→`+0x28`), `payload[12]` (→`+0x2c`), and
**does not consume `payload[8]` at all** (the 0x4F1 case reads only `+0xC`; `+0x3c` is untouched).
So ISP_Dnload's third base word (arg4) is dead on this path. This is a concrete semantic mismatch
to report, not a packet-shape mismatch.

### 3.4 Guards/setup required for the 0x4F1 interpretation

Same chain as A, with index 0x4F1: state byte 3 at entry; stored dispatch byte `+0x0E == 0xFD`;
stored index `+0x12 == 0x4F1`; early stores run; state 2→3 arming requires the header u16 at bytes
6..7 nonzero; the data-stage buffer `[struct+0]` must be allocated and filled (state 2, USB core
outside windows). Uniquely for 0x4F1: no `0x40058EF8` setup calls, no `+0x3c` write, and the
`+0x2c` value is overwritten after the log. For the subsequent state-6 handoff, the same `+0x20`
allocation, `+0x3c` default, device-getter and method preconditions apply.

### 3.5 Verdict B

**PASS** — the device does `payload[12] << 8` at `0x401E1B8C`/`0x401E1B90` and uses the result as a
byte size (`+0x2c` → handoff length; also an argument to `0x401E0EA0`). **PASS (conditional)** —
this equals the host's `count×256` bulk total only with the shipped `BULK_ISP_SIZE=256`; the device
hardcodes `<<8` and does not track a 255 default. **INCONCLUSIVE** — whether the device uses that
value to bound the USB bulk receive, and whether the bulk bytes land at `payload[0]`. **Observed
asymmetry** — the host's `payload[8]`/arg4 is unconsumed on the 0x4F1 path.

## 4. Comparison C — H12 chain, edge by edge

Legend: DIRECT = in-image instruction sequence; DATA FLOW = value produced and consumed with the
producer named; INDIRECT TARGET RESOLVED = register target computed from a named field; UNKNOWN =
runtime object/value/medium not in the inspected bytes.

| # | Edge | Grade | Evidence / why |
|---|---|---|---|
| 0 | Sender builds the 12-byte/16-byte command with caller-selected u32s | **DIRECT (host)** | T-067 Claim A/B PASS. Values are caller-supplied, not hardcoded. |
| 1 | Host `Request/Index/Length` bytes arrive at device header `+0x0E/+0x12/+0x14` | **UNKNOWN** | Host driver-struct offsets INCONCLUSIVE (T-067); device USB core outside windows. Values match numerically but placement is not shown. |
| 2 | State 2 parses the 8-byte header and arms state 3 when the bytes-6..7 u16 is nonzero | **DIRECT** | `0x401E12C0–1374`, `0x401E17C8/17CC`, `0x401E19B0`. |
| 3 | State-3 handler selects 0xFD and index 0x4F1/0x4F7 | **DIRECT** | `0x401E1A34/A3C`; `0x401E1B4C–1B58`; tables at `0x401E1B60`/`0x401E12A4`. |
| 4 | Device reads payload u32s at +0/+4/+8 (and +0xC) as LE | **DIRECT** | `0x4002116C` LE algorithm; call sites `0x401E1B1C/1B28/1D68/1B84`. |
| 5 | Values land at `+0x28` (source address), `+0x2c` (size), `+0x3c` (boot address) | **DIRECT** | `0x401E1B20/1B30/1D74`; format strings `dramFWUpDnAddr`/`size`/`boot Addr`. |
| 6 | Fields reach the `0x3F00D000` handoff and the loader's DMA source/size/dest | **DIRECT / DATA FLOW** | `0x401E1FC8–1FDC` → `0x401EB1F0–384` → stub `0x401ED078–0F0`. |
| 7 | The bytes at `pispBuf` are host-supplied | **UNKNOWN** | The loader copies from `+0x28`, but no in-image writer ties that address to the USB bulk payload. |
| 8 | Those bytes are USB-sourced vs internal-storage-sourced | **UNKNOWN** | The only visible in-image producer before the handoff is the device #1 read (`0x401E1F90`, op 0xA) into `base+0x800` → memcpy to `0x3F000000` (`0x401E1FA8–1FBC`). The bulk-write landing site is outside the windows. Neither source is established. |
| 9 | `pbaseBuf` is executable at handoff | **UNKNOWN** | `blx r4` (`0x401ED154`) proves intent to transfer control to `handoff[8]`; no MPU/MMU/cache configuration evidence. `0x40000000` is a value, not a proven mapping; the stub special-cases it (`0x401ED144–0x401ED154`). |
| 10 | Control transfer actually occurs | **INDIRECT TARGET RESOLVED (slot) / UNKNOWN (value)** | `r4` is loaded from `[handoff+8]` (`0x401ED07C`) and `blx`ed; the runtime value is host-supplied (0x4F7) or leftover/default (0x4F1). |
| 11 | Persistent-write side effects | **UNKNOWN** | No flash/NAND store in the inspected pair windows; risk is deferred to the host-supplied destination and the unknown device read / `0x401E0EA0`. |

**Answers to the five framed questions.**

1. **Does the sender supply address+length values?** Yes, structurally: the host's caller u32s at
   packet 0/4/8 are consumed by the device as source address (`+0x28`), byte size (`+0x2c`) and boot
   address (`+0x3c`). This is a *mechanism* result; concrete values are unobserved.
2. **Is the source of the bytes at pispBuf established?** No. The pointer flow is established; the
   byte provenance is not.
3. **Are those bytes necessarily USB-sourced vs internal-storage-sourced?** Neither is established.
   The visible in-image producer is a device read into `base+0x800` and a memcpy to `0x3F000000`;
   whether `pispBuf` equals `0x3F000000` is a host convention not present in the image.
4. **Is pbaseBuf executable at handoff?** Not established. No mapping/permission evidence; only the
   `blx` intent and the default value.
5. **Does the sequence depend on an app/ISP environment with persistent-write side effects?** Yes, it
   depends on the running APP dispatcher/state machine and the device-object getter — it is not a
   pre-main/ROM path. In the inspected windows there is no persistent write; the pair writes only
   RAM fields and the state byte. The 0x76 storage-write family (confirmed items 30/35/39) is a
   different command family and is not invoked by these windows. Do not read this as a proof of
   side-effect freedom: the host-supplied destination, the executed code and the device read are
   unexamined.

**Overall H12:** pointer/field flow is now connected end-to-end on the device side; **byte
provenance and executability remain UNKNOWN**, so host-controlled bytes → execution is **not
established**.

## 5. Differences / corrections relative to prior reports

1. **T-045/T-046 header-field naming.** They describe `r8=ldrh[+0x10]` as wLength and
   `r7=ldrh[+0x14]` as wValue. The instructions show `+0x10` = header bytes 2..3 and `+0x14` =
   bytes 6..7 (standard-USB wValue / wLength, respectively); the state-2 data-stage gate
   (`0x401E17C8`) tests the bytes-6..7 value, i.e. the true wLength. This is a naming correction
   only; it does not change the 0x4F7/0x4F1 mapping. Grade: **correction, scoped to labels**.
2. **T-046 §5 item 4 is incomplete, not wrong.** It says 0x4F1 overwrites `+0x2c` with
   `payload[12]≪8`. Add: 0x4F1 *also* runs the early stores (`+0x28=payload[0]`,
   `+0x2c=payload[4]` then overwritten), does **not** write `+0x3c`, skips the `0x40058EF8` setup
   calls, and sets state 6. The 0x4F1 path therefore re-uses a stale/default boot address.
3. **T-045's "state 6 = 0x401E1F40" is confirmed at the table level** (`0x401E12B4`, index 4 of
   `state−2`), with no direct B/BL to it (whole-slice word scan; computed targets are a blind spot).
4. **PR #5 H2/H3.** H2's "structural compatibility" is now device-confirmed at instruction level;
   "device applicability" (runtime acceptance) remains UNKNOWN. H3's "consistent" is exact only for
   `BULK_ISP_SIZE=256`; the device hardcodes `<<8` and does not follow the 255 default.
5. **T-067 caveat 1 applies throughout.** `0xFD/0x04F7` and `0xFD/0x04F1` are quoted only as the
   shipped-INI values after `Load_IniFile`; the device has no INI and the host functions hardcode
   neither the request/index nor 256.

## 6. Negative controls / reproduction

`python3 scripts/disassembly/t068_reconcile.py` → **exit 0, 138/138 PASS**, Capstone 5.0.7.
The harness is deterministic and opens the APP slice `rb` only. It asserts: SHA-256; every cited
instruction word and literal slot/value; the state and sub-dispatch tables; the early-store guard
for 0x4F7/0x4F1/0x4F4/0x4F5 (including the "0x4F4-only" wrong-guard control); the LE reader
against a big-endian oracle; the LSL #8 decode against #7/#9; the add-immediate 12 against 8/16;
the store censuses (exactly one store in each handler window, at `+0x3c` / `+0x2c`); the
`FUN`/handoff/stub length flow; and the ceiling/count arithmetic with unit 256 vs 255, including a
floor-division rejection at 257.

Controls that could have failed: an early run failed on my own `ldr` literal helper reading the
slot address instead of the slot value; fixed in the task script. The `b_target` decoder deliberately
handles only `B/BL` with `cond≠0xF` (the known `BLX(imm)` H-bit trap in T-044/T-045 scripts is not
implemented, and no cited site is `BLX(imm)`). The whole-slice "no direct B/BL to `0x401E1F40`"
check is scoped: computed/register targets and other instruction modes are blind spots.

## 7. Verdicts and handoff

| Comparison | Verdict | Scope |
|---|---|---|
| **A — 0x04F7 layout** | **PASS (device field mapping / structural compatibility)**; **INCONCLUSIVE (exchange)** | Device reads +0/+4/+8 → `+0x28/+0x2c/+0x3c` → handoff source/size/dest. No proof the host bytes reach those header fields or that the device accepts the command. |
| **B — 0x04F1 size** | **PASS (device `payload[12]<<8` → byte size)**; **PASS conditional (matches host count×256 only at BULK_ISP_SIZE=256)**; **INCONCLUSIVE (USB transfer-length role)** | Device hardcodes `<<8`; no config read. Host arg4/`payload[8]` unconsumed on this path. |
| **C — H12 chain** | **UNKNOWN (byte provenance + executability)** | Pointer flow DIRECT/DATA FLOW; the USB-vs-storage source and `pbaseBuf` executability are UNKNOWN. |

**Persistent-write note.** The 0x04F7/0x04F1 handler windows contain only RAM stores (`0x40FD0D50`
fields, the `0x40D79B21` state byte) and calls to `0x40004064` (log), `0x4002116C` (read),
`0x40058EF8` (0x4F7 setup), `0x40021C7C` (device getter), `0x40008B8C` (memcpy) and `0x401EB1EC`
(loader). No flash/NAND erase/program store is present. Persistence risk is **deferred**: the loader
DMA-writes to the host-supplied `pbaseBuf` and `blx`es it, and the device read/`0x401E0EA0` are
unexamined. The 0x76 family's confirmed storage write (items 30/35/39) is a separate path; this pair
does not call it in these windows. This is a bounded negative, not a global side-effect claim.

**Single most important remaining H12 gap.** The **byte-provenance edge at `pispBuf`**: does the
host's post-command bulk payload land at the host-selected `pispBuf` (USB-sourced), or does the loader
copy bytes produced by the device #1 read / `0x3F000000` staging (internal-sourced)? The in-window
evidence shows the pointer flow and the device read, but not where the bulk bytes land. Note that both
0x4F1 and 0x4F7 call `0x401E0EA0(op=3, pispBuf, size)` at `0x401E1D90` — the only in-window consumer
that could plausibly be a receive/queue submission; its body is outside the assigned windows.

**Next smallest experiment.** Disassemble `0x401E0EA0` and its immediate callees with the op
argument (`r0=1` from `0x401E1890`, `r0=3` from `0x401E1D90`) and determine whether op=3 programs a
USB endpoint/DMA to write `size` bytes to `pispBuf`, or merely queues a descriptor for the device #1
read. One bounded function plus its op-3 callee (≈2–3 functions) discriminates USB-sourced from
storage-sourced bytes without any hardware action. If it is a receive submission, the next check is
`pbaseBuf` executability (MPU/MMU/cache setup); if it is not, the device #1 `[obj+0x60]` read becomes
the primary producer and H12 stays storage-mediated/UNKNOWN.

## 8. Artifacts

| Path | Purpose |
|---|---|
| `research/protocol/T-068-frm-xhalf-reconciliation.md` | this report |
| `scripts/disassembly/t068_reconcile.py` | deterministic read-only harness, exit 0, 138/138 |
