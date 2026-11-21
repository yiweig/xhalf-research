# T-150 — who writes the 8-byte USB setup cache at `0x40FC7CEA..0x40FC7CF2`?

**Task:** T-150 (`disassembly-analyst`), under the owner-approved **sixth narrow T-056
exception (2026-11-21)**. Scope is exactly the question below; the T-056 STOP otherwise
stands. No UPD bytes were opened, no device/USB/network/emulation interaction, no new
extraction, no writes under `firmware/`, no Linear/Notion writes, nothing promoted.
The legacy repository `yiweig/fujifilm-firmware-playground` was not touched. T-148
(commit `a317db6`) and T-149 (commit `8428ae3`) are cited as validated contracts, not
re-derived.

**Status:** investigative, **pending independent validation** (separately chartered).

**Question.** The UVC completion site `0x401BCD10` reads `bRequest`/`wValue`/`wIndex`/
`wLength` from the cached setup packet at `[0x40FC7C0C+0xde .. +0xe5]`. T-148 left the
writer of those 8 bytes **INCONCLUSIVE** (C10). Who writes the cache?

---

## 0. Bottom line

1. **PASS-copy.** The cache is written by the UVC class handler itself:
   `memcpy(dst = 0x40FC7CEA, src = r6, len = 8)` at **`0x401BCBC0`**, inside
   `0x401BC540` (`vndr/usb_uvc.c`). The function called through `r3` is `0x40008B8C`, a
   textbook ARM `memcpy` (dst = r0, src = r1, len = r2).
2. On that call **`r6` is the handler's entry argument `r0`, the setup-packet pointer**
   (`0x401BC550 mov r6,r0`). The only other write to `r6` in the function,
   `0x401BC604 add r6,r1,r2,lsl#8`, lies in the **IN fall-through** that the OUT branch
   `0x401BC5F4 bge 0x401BCB9C` skips. `wLength` (`sl`) is computed at `0x401BC5E8`,
   *before* that branch, so it is valid on the OUT path.
3. The setup pointer reaches `0x401BC540` by a fully traced code path:
   **USB IRQ callback id 0** (`0x401DF3D0`) copies the 8 setup bytes from the controller's
   **EP0 FIFO `0x10005200`** (or the controller window `0x10005120`) into a type-4
   message → queue 0 (USBCONTROL) → `0x401E0D18` → `usb_dev_req.c` (`0x401E941C`) →
   **class request** `0x401B9AE8`, which copies the same 8 bytes into a **type-0xE**
   message → queue 1 (USBTARGET) → stub `0x401BA0C0` (`[target+0x40]`) → target-4
   handler `0x402E0EC4` → `0x401BC540` → `memcpy` into the cache.
4. **No other writer.** A whole-slice store census (immediate + register-offset +
   computed-base + call-argument forms) finds no store into
   `[0x40FC7CEA,0x40FC7CF2)`, and exactly one call argument equal to the cache start —
   the `0x401BCBC0` memcpy. Adjacent single-byte writers (`+0xdd`, `+0xe6`) are
   detected and are outside the cache.
5. **C10 upgrades INCONCLUSIVE → DIRECT.** The cache is an exact 8-byte copy of the host's
   setup packet at the code level. Every link from the EP0 FIFO to the post site is
   DIRECT or INDIRECT-RESOLVED; only the physical host→controller delivery (T-148 link 1)
   remains runtime/UNKNOWN, as T-148 already graded it.

**This corrects T-148 §4.1.** T-148 read `0x401BCBBC ldr r0,=0x40FC7CEA` as a
"diagnostic tag" feeding a "hexdump(setup,8)". It is the **destination argument of a
memcpy**: `r0 = cache`, `r1 = r6 = setup`, `r2 = 8`, `r3 = 0x40008B8C`. T-148's
store-only scan could not see it because the write is performed inside the callee.

---

## 1. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (context) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20,0x9E1C120)` |
| APP size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed, matches**) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash-pinned loader, address translation); Capstone 5.0.7 (`CS_ARCH_ARM/CS_MODE_ARM`, detail on) for operand decoding; every consequential word independently asserted from raw little-endian bytes |
| Reproduction | `python3 scripts/disassembly/t150_setup_cache_writer.py` → **120 PASS, 0 FAIL, exit 0**; two runs byte-identical (output SHA-256 `e1f769b2de6675abf9f774af54cb54183791120168af3184f22d79c8aebda2de`) |
| REA | not used (Ghidra provider unconfigured). Bounded A32 decoders + independent raw-word checks. |

**Address model.** `VA = 0x40000000 + slice_offset`, container offset =
`VA − 0x40000000 + 0x8FE3D20` (**PROVISIONAL-strong**; physical load address UNKNOWN).
Every range is **end-exclusive**. The UVC object `0x40FC7C0C` and the cache lie **beyond
the slice** (`> 0x40E38400`), i.e. in BSS/RAM; only their addresses and the in-image code
that touches them are used. The cache is therefore not in the slice to read; its writer
and readers are.

Key container offsets (slice offset = VA − 0x40000000):

| VA | slice offset | container offset |
|---|---|---|
| `0x401BC540` handler | `0x1BC540` | `0x91A0260` |
| `0x401BCBBC`/`0x401BCBC0` memcpy dst/call | `0x1BCBBC`/`0x1BCBC0` | `0x91A08DC`/`0x91A08E0` |
| `0x40008B8C` memcpy | `0x008B8C` | `0x8FEC8AC` |
| `0x401DF3D0` setup callback | `0x1DF3D0` | `0x91C30F0` |
| `0x40055F2C`/`0x40055F90` setup copies | `0x055F2C`/`0x055F90` | `0x9039C4C`/`0x9039CB0` |
| `0x401E0D18` queue-0 type-4 case | `0x1E0D18` | `0x91C4A38` |
| `0x401E941C` usb_dev_req.c | `0x1E941C` | `0x91CD13C` |
| `0x401B9AE8` class forwarder | `0x1B9AE8` | `0x919D808` |
| `0x402E0F1C` target-4 registration | `0x2E0F1C` | `0x92C4C3C` |

---

## 2. The writer: `memcpy(0x40FC7CEA, setup, 8)` at `0x401BCBC0`

### 2.1 The OUT path of `0x401BC540`

`0x401BC540` is a state machine keyed on `[0x40D79270+0x23f]`. On state 1/2 it processes
the setup packet in `r0`; on state 3 it takes the completion branch (T-148 §3.4). The
relevant setup-path instructions (all words asserted in the script):

```
401bc540  E92D4FF0  push {r4-r11,lr}
401bc544  E59F581C  ldr  r5,=0x40D79270        ; state object
401bc54c  E5D5123F  ldrb r1,[r5,#0x23f]        ; state
401bc550  E1A06000  mov  r6,r0                 ; *** r6 = setup pointer ***
401bc554  E3510001  cmp  r1,#1
401bc558  3A0001FB  blo  0x401BCD4C            ; state<1 -> out
401bc55c  E3510002  cmp  r1,#2
401bc560  9A000002  bls  0x401BC570            ; state 1/2 -> setup
401bc564  E3510003  cmp  r1,#3
401bc568  1A0001F7  bne  0x401BCD4C
401bc56c  EA00019A  b    0x401BCBDC            ; state 3 -> completion
...
401bc570  E59F58F4  ldr  r5,=0x40FC7C0C        ; UVC object
401bc574  E5D03004  ldrb r3,[r0,#4]            ; b4
...
401bc59c  E5D0A006  ldrb sl,[r0,#6]            ; b6
401bc5a0  E5D09007  ldrb sb,[r0,#7]            ; b7
...
401bc5d4  E20BB060  and  fp,fp,#0x60           ; b0 & 0x60
401bc5d8  E35B0020  cmp  fp,#0x20              ; class request?
401bc5dc  E59558D8  ldr  r5,[r5,#0xd8]         ; data-stage buffer
401bc5e0  1A0001DE  bne  0x401BCD60
401bc5e4  E1D620D0  ldrsb r2,[r6]              ; b0, signed
401bc5e8  E08AA409  add  sl,sl,sb,lsl#8        ; *** wLength (before branch) ***
401bc5ec  E3520000  cmp  r2,#0
401bc5f0  E6FFA07A  uxth sl,sl
401bc5f4  AA000168  bge  0x401BCB9C            ; *** OUT path ***
401bc5f8  ...                                  ; IN fall-through
401bc604  E0816402  add  r6,r1,r2,lsl#8        ; IN only: r6 <- wIndex
```

The OUT path (`b0` bit 7 clear ⇒ host-to-device) jumps to `0x401BCB9C`, **skipping**
`0x401BC5F8..0x401BCB98`, including the `add r6,...` at `0x401BC604`. Therefore on the
OUT path `r6` still holds the entry argument `r0` (the setup pointer) and `sl` holds
`wLength`.

### 2.2 The copy

```
401bcb9c  E35A0000  cmp  sl,#0                  ; wLength == 0?
401bcba0  0A00006E  beq  0x401BCD60
401bcba4  E59F21BC  ldr  r2,=0x40D79270         ; state object
401bcba8  E3A01003  mov  r1,#3
401bcbac  E5C2123F  strb r1,[r2,#0x23f]         ; state = 3
401bcbb0  E59F31E8  ldr  r3,=0x40008B8C         ; *** memcpy ***
401bcbb4  E1A01006  mov  r1,r6                  ; src = setup pointer
401bcbb8  E3A02008  mov  r2,#8                  ; len = 8
401bcbbc  E59F01E0  ldr  r0,=0x40FC7CEA         ; *** dst = cache ***
401bcbc0  E12FFF33  blx  r3                     ; memcpy(cache, setup, 8)
401bcbc4  E3A00001  mov  r0,#1                  ; channel 1 (OUT receive)
401bcbc8  E1A01005  mov  r1,r5                  ; buffer = [obj+0xd8]
401bcbcc  E1A0200A  mov  r2,sl                  ; wLength
401bcbd0  E59F31C4  ldr  r3,=0x401E0EA0         ; submit
401bcbd4  E12FFF33  blx  r3
```

The literals are asserted directly:

* pool `0x401BCDA0 = 0x40008B8C` (`memcpy`)
* pool `0x401BCDA4 = 0x40FC7CEA` (= `0x40FC7C0C + 0xde`, the cache start)

### 2.3 `0x40008B8C` is memcpy

```
40008b8c  E92D4001  push {r0,lr}
40008b90  E1803001  orr  r3,r0,r1
40008b94  E2133003  ands r3,r3,#3              ; alignment test
40008b9c  E3D2300F  bics r3,r2,#0xf
40008bac  E8B11070  ldm  r1!,{r4,r5,r6,ip}     ; *** src = r1 ***
40008bb0  E8A01070  stm  r0!,{r4,r5,r6,ip}     ; *** dst = r0 ***
40008bdc  E2522001  subs r2,r2,#1               ; *** len = r2 ***
40008be0  24D1C001  ldrbhs ip,[r1],#1
```

This is the standard ARM `memcpy` (word copy with byte tail; r0 = dst, r1 = src,
r2 = len). It is called from dozens of sites across the image, so its identity does not
depend on this one caller. **The write is inside the callee**, which is why T-148's
store-only scan missed it.

### 2.4 The post site reads the same bytes

On state 3 the completion branch reads the cache (T-148/T-149 contract, words
re-asserted here):

```
401bcbdc  E59F0188  ldr  r0,=0x40FC7C0C
401bcbe0  E5D010DF  ldrb r1,[r0,#0xdf]   ; bRequest
401bcbe4  E5D030E0  ldrb r3,[r0,#0xe0]   ; wValue low
401bcbe8  E5D080E1  ldrb r8,[r0,#0xe1]   ; wValue high
401bcbec  E5D020E2  ldrb r2,[r0,#0xe2]   ; wIndex low
401bcbf0  E5D070E3  ldrb r7,[r0,#0xe3]   ; wIndex high
401bcbf4  E5D040E4  ldrb r4,[r0,#0xe4]   ; wLength low
401bcbf8  E5D060E5  ldrb r6,[r0,#0xe5]   ; wLength high
401bcbfc  E590C0D8  ldr  ip,[r0,#0xd8]   ; pSR
401bcc00  E5D000DE  ldrb r0,[r0,#0xde]   ; b0
401bcd10  E59FC080  ldr  ip,=0x401C16CC  ; dispatcher
```

So the cache layout is exactly the USB setup packet: `+0xde` = `bmRequestType`,
`+0xdf` = `bRequest`, `+0xe0..e1` = `wValue`, `+0xe2..e3` = `wIndex`,
`+0xe4..e5` = `wLength`. The memcpy at `0x401BCBC0` writes all 8 bytes in one go.

---

## 3. Where the setup pointer comes from (the reception path)

The pointer `r0` given to `0x401BC540` is `msg[+4]` of a USBTARGET queue-1 message: the
dispatch stub `0x401BA130` does `ldmib r2,{r0,r1}` (T-076/T-148). The producer chain is
fully in-image:

```
host USB SETUP transaction
      │  (physical controller/DMA — runtime, not claimed)
      ▼
controller EP0 FIFO 0x10005200  (or window 0x10005120)
      │  USB IRQ callback id 0 = 0x401DF3D0
      │    0x401DF3D4 mov r0,#8 ; alloc(8)
      │    0x401DF3F4/F8 select copy A/B on [0x40FD0CF0+8]
      │    0x40055F2C: ldrh count [0x10005410]; cmp #8; byte loop [0x10005200] -> dst
      │    0x40055F90: byte loop [0x10005120] -> dst
      │    0x401DF42C mov r3,#4 ; strh -> type 4 ; 0x401DF428 queue 0
      ▼
USBCONTROL task 0x401E0E6C -> 0x401E0B98 (queue-0 dispatch)
      │  type 4 -> 0x401E0D18
      │    0x401E0D70 ldr r3,=0x401E941C ; ldmib r4,{r0,r1} ; blx
      ▼
usb_dev_req.c 0x401E941C
      │  0x401E9420 ldrb r5,[r0] ; 0x401E9428 and #0x60 ; cmp #0x20
      │  class -> 0x401E950C ldr r3,=0x401B9AE8 ; blx
      ▼
class forwarder 0x401B9AE8
      │  alloc(8); 0x401B9AFC mov r3,#0xE ; strh type 0xE
      │  0x401B9B10-14 copy 8 bytes setup -> payload
      │  0x401B9B24 ldr r3,=0x401E0090 ; 0x401B9B28 mov r0,#1 ; blx  (queue 1)
      ▼
USBTARGET task 0x401BA2B8 -> 0x401BA030 (queue-1 dispatch)
      │  type 0xE -> stub 0x401BA0C0
      │    0x401BA0C4 ldrb idx ; 0x401BA0CC ldr r3,[base+4*idx+0x40]
      ▼
target-4 handler 0x402E0EC4  (idx 4)
      │  UVC branch (else of the HID test): 0x402E0F00 ldr r3,=0x401BC540 ; blx
      ▼
0x401BC540 -> memcpy(0x40FC7CEA, setup, 8)
```

### 3.1 The setup callback (`0x401DF3D0`)

```
401df3d0  E92D4038  push {r3,r4,r5,lr}
401df3d4  E3A00008  mov  r0,#8
401df3d8  E59F30C8  ldr  r3,=0x401BD1FC        ; message allocator
401df3dc  E12FFF33  blx  r3                    ; obj = alloc(8)
401df3e0  E59F30C4  ldr  r3,=0x40FD0CF0        ; USB driver state
401df3e4  E5904004  ldr  r4,[r0,#4]            ; payload
401df3e8  E5D33008  ldrb r3,[r3,#8]            ; source selector
401df3ec  E1A05000  mov  r5,r0
401df3f0  E3530000  cmp  r3,#0
401df3f4  159F30B4  ldrne r3,=0x40055F90       ; copy A (window 0x10005120)
401df3f8  059F30B4  ldreq r3,=0x40055F2C       ; copy B (EP0 FIFO 0x10005200)
401df3fc  E1A00004  mov  r0,r4
401df400  E3A01008  mov  r1,#8
401df404  E12FFF33  blx  r3                    ; copy 8 setup bytes
401df408  E5D43000  ldrb r3,[r4]               ; b0
...
401df42c  E3A03004  mov  r3,#4
401df430  E1C530B0  strh r3,[r5]               ; type = 4
401df434  E3A00000  mov  r0,#0                 ; queue 0
401df438  E59F307C  ldr  r3,=0x401E0090
401df440  E12FFF33  blx  r3                    ; send USBCONTROL
```

`0x40055F2C` reads a 16-bit count at `0x10005410`; when it equals 8 it copies 8 bytes
from **`0x10005200`** (the EP0 FIFO — T-098: EP0 → `+0x200`, EP2 → `+0x204`,
EP3 → `+0x208`). Otherwise it copies 8 bytes from **`0x10005120`**, a controller
window. Both sources are USB-controller MMIO; the copy length is exactly 8.

The callback is installed in USB init as id 0:

```
401e05a4  ldr r1,=0x401DF3D0     (pool 0x401E06E0)
401e05a8  mov r0,#0              ; callback id 0
401e05ac  blx r4                 ; installer 0x40008F28
```

The installer stores the callback at `[0x40E48D5C + 8 + 4*id]`; the USB IRQ handler
`0x40008DE4` dispatches status bits through the mapping at `0x40ADF0A8` to those ids.
The function's own behaviour (read 8 bytes, inspect `b0`, post to `usb_dev_req.c`) is
the definitive evidence that it is the SETUP handler.

### 3.2 The class branch (`0x401E941C`)

```
401e941c  E92D4073  push {r0,r1,r4,r5,r6,lr}
401e9420  E5D05000  ldrb r5,[r0]              ; b0
401e9428  E2055060  and  r5,r5,#0x60
401e942c  E3550020  cmp  r5,#0x20             ; class?
401e9430  0A000035  beq  0x401E950C
401e9434  E3550040  cmp  r5,#0x40             ; vendor?
401e9438  0A000035  beq  0x401E9514
...
401e950c  ldr  r3,=0x401B9AE8                 ; class-request handler
401e9518  blx  r3
```

`0x401E941C` also carries the strings `usb_dev_req.c` and
`"Un-implemented device request"`, identifying it as the standard-device-request
dispatcher.

### 3.3 The class forwarder (`0x401B9AE8`)

```
401b9ae8  E92D4010  push {r4,lr}
401b9aec  E59F3040  ldr  r3,=0x401BD1FC        ; alloc
401b9af0  E1A04000  mov  r4,r0                 ; setup pointer
401b9af4  E3A00008  mov  r0,#8
401b9af8  E12FFF33  blx  r3                    ; obj = alloc(8)
401b9afc  E3A0300E  mov  r3,#0xE
401b9b00  E5902004  ldr  r2,[r0,#4]            ; payload
401b9b04  E1C030B0  strh r3,[r0]               ; type = 0xE
401b9b10  E7D40003  ldrb r0,[r4,r3]            ; setup[i]
401b9b14  E7C20003  strb r0,[r2,r3]            ; payload[i]
401b9b1c  E3530008  cmp  r3,#8
401b9b20  1AFFFFFA  bne  0x401B9B10
401b9b24  E59F300C  ldr  r3,=0x401E0090
401b9b28  E3A00001  mov  r0,#1                 ; queue 1 (USBTARGET)
401b9b2c  E12FFF33  blx  r3
```

The 8 setup bytes are copied verbatim into a type-0xE message and sent to queue 1.

### 3.4 The dispatch to target 4

Queue-1 type 0xE is entry 14 of the dispatch table at `0x401BA048`; the word at
`0x401BA080` is **`0x401BA0C0`**. That stub selects

```
401ba0c0  E59F3084  ldr  r3,=0x40FC7B78
401ba0c4  E5D31014  ldrb r1,[r3,#0x14]         ; active target index
401ba0c8  E0833101  add  r3,r3,r1,lsl#2
401ba0cc  E5933040  ldr  r3,[r3,#0x40]         ; handler at +0x40
```

Target 4's `+0x40` slot is set to `0x402E0EC4` by the registration at `0x402E0F1C`
(`arg2 = 0x402E0EC4`, `registrar = 0x401BA258` writes `[base+4*idx+0x40]`; the same
registrar also writes `+0x2c`, which is why T-148 saw the same handler for types
7/10/12). The type-0xE value is asserted (table word `0x401BA080 = 0x401BA0C0`).

`0x402E0EC4` then selects the UVC branch and calls `0x401BC540` with the setup pointer:

```
402e0ec8  ldrb ip,[r0,#4]        ; setup b4
402e0ed0  cmp  ip,#2             ; HID?
402e0ed8  beq  0x402E0EEC
402e0edc  ldrb ip,[0x4138DD48]   ; HID/UVC selector
402e0ee4  cmp  ip,#2
402e0ee8  bne  0x402E0F00        ; UVC
...
402e0f00  ldr  r3,=0x401BC540
402e0f04  blx  r3
```

Registration extents: `0x402E0F1C..0x402E0F5C` (target 4);
`0x401BD000..0x401BD040` (target 3, same handler `0x401BC540`).

---

## 4. Store census — methodology and result

T-148's negative was a **store-opcode** scan with immediate offsets. It missed the
memcpy because the write happens in a callee. T-150 re-runs the census with a broader,
stated methodology:

1. **Decode coverage.** ARM A32, every 4-byte-aligned word of the 14,910,464 B slice
   (3,727,616 words) decoded with Capstone 5.0.7. Undecodable words are barriers that
   clear the local constant map.
2. **Addressing modes.** Both **immediate-offset** stores (`STR/STRB/STRH/STRD`
   `[Rn,#imm]`) and **register-offset** stores (`[Rn,Rm]`) are decoded; `STM*` is
   included. The prefilter mask for a single-data-transfer store is
   `(word & 0x0C100000) == 0x04000000` (bits 27-26 = 01, bit 20 = 0); Capstone supplies
   the operand detail. This is a *complete* store-class mask for A32 data processing,
   not a single-offset heuristic.
3. **Constant bases.** A block-local forward constant propagation tracks
   `LDR-literal(PC)`, `MOV/MOVW/MOVT #imm`, and `ADD/SUB #imm`. Branch **targets** are
   hard leaders (map cleared); a `BL/BLX` invalidates only AAPCS caller-saved registers
   (r0-r3, r12, lr), so callee-saved bases (r4-r11) survive a call.
4. **Computed stores.** If base and index are both known, the effective address is
   computed; if the index is unknown the store is reported as **UNRESOLVED** for audit.
5. **Call arguments.** Every `BL/BLX` checks `r0-r3` (r0-r2 for `BLX reg`, where
   operand 0 is the target). This is how a **memcpy-style writer** is detected: the
   pointer is passed, not stored.

**Results (asserted by the script):**

* Object-window stores with a literal-derived base in
  `[0x40FC7000,0x40FC9000)`: **313 resolved, 4 unresolved**.
* Resolved stores with effective address in `[0x40FC7CEA,0x40FC7CF2)`: **0**.
* Call arguments in `[0x40FC7CEA,0x40FC7CF2)`: **exactly one** —
  `0x401BCBC0 blx, arg r0 = 0x40FC7CEA` (the writer).
* Negative controls: the census **detects** the adjacent writers
  `0x4031D77C strbeq r3,[r2]` → `0x40FC7CF2` (`+0xe6`),
  `0x4031DA50 strb r5,[r4]` → `0x40FC7CE9` (`+0xdd`), and
  `0x401BC6C4 strb r3,[r2,#0xdd]` → `0x40FC7CE9`. All are outside the 8-byte cache.

**The four UNRESOLVED computed-index stores** (base, index unstated) are all into other
objects and cannot reach `0xEA..0xF2`:

| Site | Instruction | Base | Object |
|---|---|---|---|
| `0x401BA25C` | `str r1,[ip,r0,lsl#2]` | `0x40FC7B78` | per-target handler slots (idx ≤ 4) |
| `0x401BB838` | `strb r0,[r3,r1]` | `0x40FC7DE9` | a different object |
| `0x401BBC3C` | `strb r4,[r1,r2]` | (stale `0x40FC7D1C`) | a different object |
| `0x401C16AC` | `str r1,[r3,r0,lsl#2]` | `0x40FC84C0` | EUC dispatcher table (id-indexed) |

---

## 5. Alternatives and scoped negatives

* **"The cache is a fixed internal template."** Excluded: the only writer copies the
  handler's setup argument into the cache. No literal template exists at or near the
  cache (the surrounding literals are pointers, not data).
* **"The write is a diagnostic hexdump."** Excluded: `r3 = 0x40008B8C` is memcpy
  (`ldm r1!/stm r0!`); T-148's "hexdump/tag" reading of `0x401BCBBC-BC0` is corrected.
* **"Another function writes the cache."** Scoped negative: the census above finds no
  direct/computed store and only the one call pointer. Blind spots are listed in §7.
* **"The EP3/type-10 notification also reaches the handler."** Yes, `0x401DF95C`
  (USB IRQ callback id 4) reads the **EP3** FIFO `0x10005208` via `0x40056340` and posts
  **type 10**, which dispatches through `[target+0x2c]` — also `0x402E0EC4` for targets
  3/4. So a type-10 payload can reach `0x401BC540`. It is **not** the setup path: the
  cache write requires the state machine to be in state 1/2 and the payload to parse as
  a class OUT setup packet (`b0&0x60==0x20`, bit 7 clear, `wLength≠0`). The
  class-request path (type 0xE, `[target+0x40]`) is the one that carries the actual
  8-byte setup packet. This is a semantic nuance, not a change to the primary result:
  in either route the bytes entering the cache are host-supplied (setup packet or bulk
  EP3), but the *setup-packet* provenance specifically is the type-0xE path.
* **"`0x401BC540` is called from elsewhere with a different pointer."** The only two
  literal referrers are `0x402E0F00` (target 4 UVC branch) and `0x401BD010` (target 3
  registration, same function/slots). No direct `BL` caller exists (the calls are
  register-indirect `blx r3`), which is why `locate.py callers` reports 0.

---

## 6. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T150-C0** | Provenance: slice size/SHA-256, index SHA-256, address model, tool versions | **PASS** |
| **T150-C1** | The writer is `memcpy(0x40FC7CEA, r6, 8)` at `0x401BCBC0`; `0x40008B8C` is memcpy | **PASS** |
| **T150-C2** | On the OUT path `r6` is the entry setup pointer; the only other `r6` write (`0x401BC604`) is skipped by `bge 0x401BCB9C` | **PASS** |
| **T150-C3** | The cache is written *before* the data-stage receive and read on state-3 completion | **PASS** |
| **T150-C4** | Setup callback id 0 (`0x401DF3D0`) copies 8 bytes from EP0 FIFO `0x10005200`/window `0x10005120` | **PASS** |
| **T150-C5** | The class-request path (`0x401E941C` → `0x401B9AE8`, type 0xE, queue 1) copies the same 8 bytes | **PASS** |
| **T150-C6** | Type 0xE dispatches via `[target+0x40]`; target 4 registers `0x402E0EC4` there | **PASS** (INDIRECT-RESOLVED) |
| **T150-C7** | `0x402E0EC4` calls `0x401BC540` with the setup pointer | **PASS** |
| **T150-C8** | No direct/computed store and no other call pointer writes `[0x40FC7CEA,0x40FC7CF2)` | **PASS** (scoped; §7) |
| **T150-C9** | Adjacent writers (`+0xdd`, `+0xe6`) exist and are outside the cache | **PASS** (negative controls) |
| **T150-C10** | T-148 C10: the setup-cache writer is located ⇒ **INCONCLUSIVE → DIRECT** | **PASS** |

---

## 7. Setup-field provenance chain — link grades

| # | Link | Grade | Evidence |
|---|---|---|---|
| 1 | Host USB SETUP transaction → device controller | **UNKNOWN / runtime** | physical delivery; not claimed (T-148 link 1) |
| 2 | Controller EP0 FIFO/window → callback-id-0 payload | **DIRECT** | `0x40055F50-54` (FIFO `+0x200`, count `+0x410`), `0x40055F9C-A0` (window `0x10005120`), 8-byte loop |
| 3 | Callback id 0 → type 4 / queue 0 | **DIRECT** | `0x401DF42C-440` (`mov r3,#4`, `strh`, `mov r0,#0`, send) |
| 4 | Queue 0 → `0x401E0D18` → `usb_dev_req 0x401E941C` | **DIRECT** | table entry `0x401E0C50 = 0x401E0D18`; `0x401E0D74-78` (`ldmib`, `blx`) |
| 5 | `usb_dev_req` class branch → `0x401B9AE8` | **DIRECT** | `0x401E9428-430` (`and #0x60`, `cmp #0x20`, `beq`); `0x401E950C-518` |
| 6 | `0x401B9AE8` copies 8 bytes → type 0xE / queue 1 | **DIRECT** | `0x401B9B10-14` (8-byte loop), `0x401B9B24-2C` (`mov r0,#1`) |
| 7 | Queue 1 type 0xE → `0x401BA0C0` → `[target+0x40]` | **INDIRECT-RESOLVED** | table `0x401BA080 = 0x401BA0C0`; registrar `0x401BA258`; registration `0x402E0F1C` |
| 8 | `0x402E0EC4` → `0x401BC540(setup)` | **DIRECT** | `0x402E0EF4/0x402E0F00-004` |
| 9 | `0x401BC540` → `memcpy(0x40FC7CEA, setup, 8)` | **DIRECT** | `0x401BCBB0-BC0`; `r6` proof §2 |
| 10 | Cache → `0x401BCD10` post | **DIRECT** | T-148/T-149 validated; reads re-asserted §2.4 |

**End-to-end:** every code-level link from the EP0 FIFO to the post site is DIRECT or
INDIRECT-RESOLVED. The setup fields (`bRequest`, `wValue`, `wIndex`, `wLength`) are the
host's setup packet bytes from the moment they leave the controller to the moment the
post site reads them. The only remaining UNKNOWN is the physical host→controller
delivery, which is the runtime link T-148 already excluded.

---

## 8. Remaining uncertainty, blind spots, alternatives

1. **Physical delivery (UNKNOWN).** The bytes are in the controller's EP0 FIFO at the
   moment callback id 0 reads them; that the host's SETUP transaction is what filled
   them is a hardware/runtime fact, not a slice fact. A USB capture is the only
   resolver.
2. **Callback-id semantics.** Callback id 0 is *installed* as the first USB event and
   the function copies an 8-byte packet and inspects `b0`. The status-bit→id map at
   `0x40ADF0A8` was not fully decoded; the identification rests on the function's
   behaviour and the 8-byte copy. Confidence high, not instruction-mapped to a named
   "SETUP" bit.
3. **Census blind spots.** The store census is block-local. A base established in a
   predecessor block and used after a merge (without a local re-load) can be missed;
   the four unresolved computed-index stores are reported. It does not cover:
   Thumb/Thumb-2 code, DMA descriptors that write RAM without a CPU store, other
   images (UPD, zImage, rootfs — out of scope), or runtime-registered pointers.
   *Scoped wording:* "no direct/computed store **in the APP slice's A32 stream** writes
   the cache, and no other call argument equals the cache start."
4. **Type-10 alternative route (§5).** The same handler can be reached through
   `[target+0x2c]` with a non-setup payload. This does not change the setup-path result
   but means the cache is not *exclusively* reachable from the setup path.
5. **Runtime gates unchanged.** The target-4 selection, the HID/UVC selector
   `0x4138DD48`, the retail boot gate and the shell enable word are T-148 §5.3 runtime
   facts; T-150 does not change them.

---

## 9. Single best next experiment

**Independent validation of the memcpy correction and the callback-id-0 copy**, then a
runtime USB capture of the `SET_CUR` predicate (owner approval required) to confirm the
setup bytes observed on the wire equal the cache bytes.

The smallest static next step is to decode the `0x40ADF0A8` status-bit→event map and the
USB IRQ handler `0x40008DE4` to name the exact controller status bit that invokes
callback id 0, closing blind spot 2. The decisive end-to-end experiment remains the
USB capture, which is outside this static charter.

---

## 10. Handoff

* **Result and grade:** **PASS-copy**. The cache is written by
  `memcpy(0x40FC7CEA, setup, 8)` at `0x401BCBC0` in `0x401BC540`
  (`vndr/usb_uvc.c`). The setup pointer is the host setup packet delivered by the
  type-0xE class-request path from the EP0 FIFO. **T-148 C10: INCONCLUSIVE → DIRECT.**
* **New evidence:**
  1. The writer and its memcpy callee (`0x40008B8C`), with the `r6`/`add r6` control-flow
     proof.
  2. The full reception chain: callback id 0 (`0x401DF3D0`) → EP0 FIFO `0x10005200` →
     type 4/queue 0 → `usb_dev_req` → class forwarder `0x401B9AE8` → type 0xE/queue 1
     → `[target+0x40]` → `0x402E0EC4`.
  3. Correction to T-148 §4.1: `0x401BCBBC-BC0` is a memcpy, not a diagnostic hexdump.
  4. A whole-slice store census covering immediate, register-offset, computed-base and
     call-argument forms; no other cache writer.
* **Remaining uncertainty:** physical host delivery; the exact USB status bit for
  callback id 0; the type-10 alternative route; census blind spots (§8).
* **Reproducible artifacts:** `scripts/disassembly/t150_setup_cache_writer.py`
  (**120 PASS, 0 FAIL**, deterministic, fail-closed on slice SHA-256); this report.
  No firmware component was extracted or committed.
* **Failures encountered:** none blocking. One mechanical self-correction during
  script development: the census initially treated the instruction after every `BL` as
  a hard leader and lost callee-saved base registers; fixed to invalidate only
  caller-saved registers at calls. A second: the Capstone register IDs in this build
  are not the architectural numbers (R0=66, PC=11, LR=10); the final script uses the
  named constants.
* **Single best next experiment:** decode the `0x40ADF0A8` status map / `0x40008DE4`
  IRQ handler to name the callback-id-0 status bit; then a USB capture (owner approval)
  for the end-to-end check.
* Nothing is promoted; independent validation is separately chartered.
