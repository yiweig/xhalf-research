# T-148 — ThreadX USBUVC request constructor: is the EUC service byte and command string host-fed?

**Task:** T-148 (`disassembly-analyst`), under the owner-approved **fifth narrow T-056
exception (2026-11-21)**. Scope is exactly the question below; the T-056 STOP otherwise
stands. No UPD bytes were opened, no device/USB/network/emulation interaction, no new
extraction, no writes under `firmware/`, no Linear/Notion writes, nothing promoted.
The legacy repository `yiweig/fujifilm-firmware-playground` was not touched. The Linux
rootfs was not re-opened (T-146/T-147 are cited as settled).

**Status:** investigative, **pending independent validation** (T-149, separately chartered).

**Question.** In the ThreadX USBUVC path, is the EUC request's service byte (`pSR[1]`)
written from a host-supplied USB field, and is the command string (`pSR+4`) filled from
the request's data stage?

---

## 0. Bottom line

1. **PASS-host-fed (static + data-flow).** The EUC request pointer `pSR` is the USB
   class **OUT data-stage buffer** at `[0x40FC7C0C+0xd8]`. ThreadX receives the host's
   data stage into that buffer (`0x401E0EA0(1, buffer, wLength)`), then forwards the
   *same pointer* to the EUC dispatcher. `pSR[1]` and `pSR+4` are bytes of that buffer;
   no ThreadX code in the traced OUT path writes them between the receive submission
   and the EUC handler.
2. **The actual EUC post site is `0x401BCD10`, not `0x401E1EB0`.** `0x401E1EB0` is a
   different post-out family: its table index is `sb[1]` guarded to `[0x90,0xDF]`, so it
   cannot index registered entry 1. This corrects T-143 §5.2; T-145 validated the
   handler/dispatcher chain but did not test the post-site index value.
3. **`A:\RO_RES\USBUVC.BIN` is a 801-byte data resource, not the request constructor.**
   It is loaded by `sp5kResourceFileLoad(0x51, path)` at three sites; the returned
   pointer is dead in the visible path. The request-construction code is in the APP image
   (`0x401BC540`, `vndr/usb_uvc.c`). The blob's own content was not extracted (charter).
4. **The static chain exists**: host USB setup/data → USBTARGET queue 1 → `0x401BA030`
   (message types 7/10/12) → target 4 `+0x2c` = `0x402E0EC4` → `0x401BC540` (UVC branch)
   → `0x401E0EA0(1, buffer, wLength)` → completion state 3 → `0x401BCD10` → dispatcher
   `0x401C16CC` id 1 → `0x4061B004` → `0x40645900` → `pSR+4` → `0x401EFACC` → `wifi`
   dispatcher. Each link is graded in §5.
5. **What remains runtime:** actual USB enumeration/delivery; the USBTARGET current
   target being 4; the HID/UVC selector byte at `0x4138DD48` being `!= 2`; the retail
   boot gate (`0x40E38074`/`cmdTaskInit`); and the shell default-handler enable word
   `[0x40FD1210+0x2AC]`. None of these is decided by the slice.

**Answer to the task's binary.** **PASS-host-fed.** The downstream
`wifi json 100 1` → `0x1C6D71` → SaveFile chain is the validated T-138/T-143/T-145
contract, cited not re-derived. The second edge revives as a USB
host path: a host USB `SET_CUR` data stage can carry the EUC service byte and command
string to `pSR[1]`/`pSR+4`. The host request is specific but fully host-controlled:
class OUT `SET_CUR` (`bRequest=1`), `wValue` high byte `0x1C`, `wIndex=0x0503`, and a
data stage whose first byte is `3` (the EUC marker).

---

## 1. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (context) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20, 0x9E1C120)` |
| APP size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed, matches**) |
| FAT facts for `USBUVC.BIN` | `research/firmware-format/fat-parse.md` §6.1: `A:\RO_RES\USBUVC.BIN`, 801 B, one cluster (2.00 cluster 904) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, branch/literal decoders); Capstone 5.0.7 used **interactively only** (no assertion depends on it); REA not used (Ghidra provider unconfigured) |
| Reproduction | `python3 scripts/disassembly/t148_usbuvc_request.py` → **279 PASS, 0 FAIL, exit 0**; two runs byte-identical |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL-strong**; physical
load address UNKNOWN). Every range is **end-exclusive**. The console context
`0x40FD1210`, the dispatcher table `0x40FC84C0`, the UVC object `0x40FC7C0C` and the
runtime selectors lie **beyond the extracted slice** (`> 0x40E38400`); only their
addresses and the image-local code that touches them are used.

**Instruction-word checks.** The script asserts the exact little-endian word at every
cited address (e.g. `0x401BC540 = 0xE92D4FF0`, `0x401BCD10 = 0xE59FC080`,
`0x4061B004 = 0xE92D4038`), recomputes every `B`/`BL` target and every `LDR`-literal
pool with independent field extraction, and includes negative controls (a `MOV` word is
rejected as a branch; the dispatcher pool set and the single `0x4061B004` literal are
asserted). A shifted or mis-decoded range fails the script.

---

## 2. What `A:\RO_RES\USBUVC.BIN` is, and how the path initializes the UVC lane (query a)

### 2.1 The file is a small resource, not a loadable code module

`research/firmware-format/fat-parse.md` §6.1 lists `USBUVC.BIN` in `A:\RO_RES` as an
ordinary file (`attr 0x00 plain`), **801 bytes**, one cluster (2.00 cluster 904). Under
that report's volume-A formula `0xE3F20 + (cluster-2)*0x800`, the 2.00 bytes occupy the
derived container range `[0x2A6F20, 0x2A7241)` — inside FAT volume A, **not** in the APP
slice and **not** extracted (the charter forbids extracting it). 801 bytes is
descriptor-sized, consistent with a UVC descriptor/parameter blob, not a code module.

The slice calls the resource loader `0x4015CA94` (`sp5kResourceFileLoad`; the string is
in its literal pool) with `r0 = 0x51` and `r1 = 0x40C03D12` (`"A:\RO_RES\USBUVC.BIN"`)
at three sites:

| Site | Context | Call |
|---|---|---|
| `0x40523524` | UVC start handler | `sp5kResourceFileLoad(0x51, path)`; then `0x405E67B8` |
| `0x405E2E24` | `0x405E2A44`, case `0x10e7` | `sp5kResourceFileLoad(0x51, path)`; then `0x405E67B8` |
| `0x405E6804` | `0x405E67E4` | `sp5kResourceFileLoad(0x51, path)`; then `0x405E67B8` |

At each site the **return value is dead in the visible path**: the immediately following
call `0x405E67B8` sets `r0 = 0x200` and ignores the loader's result. No execution of the
loaded blob is observed at the three call sites or in the loader's immediate return
path; whether a later consumer executes it is not established (the blob was not
extracted). The UVC request-construction code is in the APP image (`0x401BC540`, whose
index record carries the `vndr/usb_uvc.c` string). **Grade: data/resource
PROVISIONAL-strong**; "descriptor content" is PROVISIONAL (the blob was not extracted),
but "the constructor is not hidden inside the blob" is supported by the visible
in-slice construction path.

### 2.2 What the path initializes

`0x405E67B8` (`[0x405E67B8, 0x405E67D8)`) registers event `0x200` with callbacks
`0x405E6430` (start) and `0x405E6370` (stop), then tail-branches to `0x4061B0BC`
(`0x405E67D4 EA00D238`). `0x4061B0BC` registers the EUC post-out handler:

* `0x501/1 → 0x4061B004` (`0x4061B0C0 mov r1,#1`; `0x4061B0C4 ldr r2,=0x4061B004`;
  `0x4061B0C8 movw r0,#0x501`; `0x4061B0CC bl 0x4038DDB0`; the `0x501` case at
  `0x4038E1A4/A8` calls `0x401C16B8`, which stores at `[0x40FC84C0+0x3FC+4*id]`).
* `0x500/0x81..0x87` register the neighbouring in-direction handlers.

So the `USBUVC.BIN` load and this registration are an **initialization** step: load the
UVC resource, install the UVC start/stop callbacks, register the EUC post-out handler.
They do not construct a request and do not execute the `.BIN`.

---

## 3. The actual EUC post site: `0x401BCD10`, not `0x401E1EB0` (query b, part 1)

### 3.1 Dispatcher and registration

`0x401C16CC` loads the table base `0x40FC84C0`; for direction `r0 != 0` it computes
`r1 = base + 4*r1` and loads `[r1+0x3FC]`; it then forwards
`(r0=r2, r1=r3, r2=[sp+8], r3=[sp+0xc])` to the handler. `0x401C16B8` stores
`callback` at `[0x40FC84C0+0x3FC+4*id]`. The `0x501/1` registration therefore makes
**id 1 = `0x4061B004`**.

### 3.2 The five literal uses of `0x401C16CC`

| Instruction | Direction `r0` | `r1` source | Can reach id 1? |
|---|---|---|---|
| `0x401BA8CC` | 0 | `lr` | no (in-direction table) |
| `0x401BCB34` | 0 | `r4` | no (in-direction table) |
| **`0x401BCD10`** | **1** | `[0x40FC7C0C+0xdf]` = setup `bRequest` | **yes, when `bRequest==1`** |
| `0x401E1780` | 0 | `r6` | no (in-direction table) |
| `0x401E1EB0` | 1 | `sb[1]`, guarded `[0x90,0xDF]` | **no** |

### 3.3 Why `0x401E1EB0` is not the EUC post

`0x401E1EB0` is inside `0x401E1280` (`usb_personality_state_machine`, validated
`[0x401E1280,0x401E2000)`). The function copies an 8-byte personality header `sb` into
`0x40FD0D50` (`sb[1] → +0xe`, `sb[2:3] → +0x10`, `sb[4:5] → +0x12`, `sb[6:7] → +0x14`)
and posts direction 1 with `r1 = sb[1]`. The guard at `0x401E1E68` is

```
add  r3, r1, #0x70
uxtb r3, r3
cmp  r3, #0x4F
bhi  0x401E1EC0          ; reject
```

which is exactly `(r1 + 0x70) & 0xFF <= 0x4F` ⇔ **`r1 ∈ [0x90, 0xDF]`**. Since the
registered EUC handler id is 1, `0x401E1EB0` *cannot* select `0x4061B004`; it is a
separate post-out family (personality ids `0x9x..0xDx`), not the EUC lane. This is a
correction to T-143 §5.2's "post-out call site is `0x401E1EB0`" sentence. T-145
validated the dispatcher/handler chain but did not check the post site's `r1` value.

### 3.4 The EUC post at `0x401BCD10`

The completion branch of the UVC class handler loads the cached setup fields:

```
0x401BCBDC  ldr  r0, =0x40FC7C0C
0x401BCBE0  ldrb r1, [r0,#0xdf]     ; bRequest (dispatch id)
0x401BCBE4  ldrb r3, [r0,#0xe0]     ; wValue low
0x401BCBE8  ldrb r8, [r0,#0xe1]     ; wValue high
0x401BCBEC  ldrb r2, [r0,#0xe2]     ; wIndex low
0x401BCBF0  ldrb r7, [r0,#0xe3]     ; wIndex high
0x401BCBF4  ldrb r4, [r0,#0xe4]     ; wLength low
0x401BCBF8  ldrb r6, [r0,#0xe5]     ; wLength high
0x401BCBFC  ldr  ip, [r0,#0xd8]     ; pSR = data-stage buffer
0x401BCC00  ldrb r0, [r0,#0xde]     ; b0
0x401BCC04  and  r0, r0, #0x60
0x401BCC08  cmp  r0, #0x20          ; class request
0x401BCC0C  bne  0x401BCD30
...
0x401BCCF8  lsr  r0, r2, #8
0x401BCCFC  cmp  r0, #5             ; wIndex high == 5
0x401BCD00  bne  0x401BCD30
0x401BCD04  str  ip, [sp]           ; pSR
0x401BCD08  str  r4, [sp,#4]        ; wLength
0x401BCD0C  mov  r0, #1             ; direction post-out
0x401BCD10  ldr  ip, =0x401C16CC
0x401BCD14  blx  ip
```

With `bRequest==1` the dispatcher selects `0x4061B004`. The post requires
`wIndex = 0x0503` (`wIndex low == 3` at `0x401BCCF8`'s predecessor switch, `wIndex
high == 5` at `0x401BCCFC`) and `b0 & 0x60 == 0x20` (class request). Those are setup
packet fields.

---

## 4. The request constructor and field provenance (query b, part 2)

### 4.1 `0x401BC540` reads the setup packet and receives the data stage

`0x401BC540` (index record: `FUN_401bc540`, string `vndr/usb_uvc.c`) is a state machine
keyed on `[0x40D79270+0x23f]`. The request path (state 1/2) reads the 8-byte setup
packet from `r0`:

| Field | Read |
|---|---|
| `b0` | `0x401BC588 ldrb fp,[r0]`; class check `0x401BC5D4 and fp,fp,#0x60` / `cmp #0x20` |
| `b1` | `0x401BC58C ldrb r4,[r0,#1]` |
| `b2` | `0x401BC590 ldrb r7,[r0,#2]` |
| `b3` | `0x401BC594 ldrb r8,[r0,#3]` |
| `b4..b5` | `0x401BC574/580` → stacked; `0x401BC604 add r6,r1,r2,lsl#8` = wIndex |
| `b6..b7` | `0x401BC59C/A0`; `0x401BC5E8 add sl,sl,sb,lsl#8` = wLength |

If `b0 < 0x80` (signed, i.e. an OUT request; `0x401BC5E4 ldrsb r2,[r6]` /
`0x401BC5F4 bge 0x401BCB9C`), and `wLength != 0`, it sets `state = 3` and submits the
data stage:

```
0x401BCBA8  mov  r1, #3
0x401BCBAC  strb r1, [r2,#0x23f]    ; state = 3
0x401BCBBC  ldr  r0, =0x40FC7CEA     ; diagnostic tag
0x401BCBC0  blx  r3                  ; hexdump(setup,8)
0x401BCBC4  mov  r0, #1              ; channel 1
0x401BCBC8  mov  r1, r5              ; buffer = [0x40FC7C0C+0xd8]
0x401BCBCC  mov  r2, sl              ; wLength
0x401BCBD0  ldr  r3, =0x401E0EA0
0x401BCBD4  blx  r3
```

The buffer is allocated once (0x10000 bytes) at `0x401BC5A8..B8` and stored at
`[0x40FC7C0C+0xd8]`; `0x401BC5DC ldr r5,[r5,#0xd8]` loads the same pointer.

`0x401E0EA0` builds a 12-byte transfer descriptor and submits an asynchronous transfer:

```
0x401E0EAC  mov  r0, #0xc
0x401E0EBC  ldr  r4, [r0,#4]        ; descriptor
0x401E0EC4  str  r7, [r4]           ; buffer
0x401E0EC8  str  r7, [r4,#4]        ; buffer
0x401E0ECC  str  r5, [r4,#8]        ; length
0x401E0F58  mov  r3, #6             ; channel-1 opcode
0x401E0F64  strh r3, [r6]
0x401E0F74  blx  r3                 ; submit
```

The bytes in the buffer are written by the USB controller/DMA from the host's data
stage. No ThreadX code copies or synthesizes them. The direction split is explicit in
the same function: the IN/response path calls the same helper with **channel 0**
(`0x401BCB7C mov r0,#0`) after building the response in the buffer, while the OUT path
uses **channel 1** (`0x401BCBC4 mov r0,#1`) and receives into it.

### 4.2 The completion path forwards the same buffer

When the transfer completes, the state machine is re-entered with `state = 3`
(`0x401BC564 cmp r1,#3` / `0x401BC56C b 0x401BCBDC`). The completion branch reads the
cached setup fields and `pSR = [0x40FC7C0C+0xd8]` (§3.4), then posts to the EUC
dispatcher. The dispatcher forwards `(r0=wIndex, r1=wValue, r2=pSR, r3=wLength)` to
`0x4061B004`.

`0x4061B004` selects `0x40645900` on `(wValue >> 8) == 0x1C` and `pSR[0] == 3`
(`0x4061B008 lsr r4,r1,#8`; `0x4061B00C cmp r4,#0x1c`; `0x4061B040 ldrb r1,[r2]`;
`0x4061B04C cmp r1,#3`; `0x4061B078 bl 0x40645900`). `0x40645900` then reads
`pSR[1]` (`0x40645904 ldrb r1,[r0,#1]`) and, for service `0x20`/`0xFF`, passes
`pSR+4` to `0x401EFACC` (`0x40645940 add r0,r4,#4`; `0x40645970 bl 0x401EFACC`).
No instruction between receive and this read writes the buffer.

**Therefore `pSR[1]` and `pSR+4` are host-supplied bytes of the USB data stage.**
The host must include `data[0] = 3` (the marker) and may put any service byte at
`data[1]` and any NUL-terminated string at `data+4`.

### 4.3 The one unresolved static link: the setup-cache writer

The completion path reads the cached setup packet at `[0x40FC7C0C+0xde .. +0xe5]`.
A whole-slice scan for immediate-offset stores to those bytes found **none** (the only
store near that range is `strb r3,[r2,#0xdd]` at `0x401BC6C4`). The copy is therefore
made by a computed pointer, the USB core outside the 12-function budget, or the USB
controller. The code's own use is nevertheless unambiguous:
`+0xde` is tested with `b0 & 0x60`, `+0xdf` is the dispatch id, `+0xe0..e1` is used as
`wValue`, `+0xe2..e3` as `wIndex`, `+0xe4..e5` as `wLength` — the exact setup-packet
layout. **Grade: cache mapping PROVISIONAL-strong; buffer provenance DIRECT/DATA FLOW.**
Even if the gate were internally generated, the *payload* (`pSR[1]`, `pSR+4`) would
still be host data; the only way to get PASS-fixed is to show `pSR` is not the buffer,
which §4.1/§4.2 contradict.

---

## 5. Static reachability from the USB receive path (query c)

### 5.1 The chain

```
host USB setup + OUT data stage
        │  (runtime enumeration/delivery — not claimed)
        ▼
USB stack → USBTARGET queue 1
        │  0x401BA2B8 USBTARGET_task_entry:
        │    0x401E0148(1, &msg) ; 0x401BA030(msg)
        ▼
0x401BA030  dispatch on msg[0] (ldrh)
        │  types 7/10/12 → 0x401BA0AC stub
        ▼
0x401BA0AC  ldr [0x40FC7B78+0x14] (current target) ; ldr [target+0x2c]
        │  target 4 registered by 0x402E0F1C
        ▼
0x402E0EC4  (target 4 +0x2c)
        │  if [setup+4]==2 or [0x4138DD48]==2 → HID 0x4032F874
        │  else → UVC 0x401BC540
        ▼
0x401BC540  read setup; if OUT + wLength>0:
        │    0x401E0EA0(1, [0x40FC7C0C+0xd8], wLength)
        ▼
USB controller writes host data into [0x40FC7C0C+0xd8]
        │  completion re-enters state 3
        ▼
0x401BCD10  post direction 1, id = setup bRequest, pSR = buffer, len = wLength
        ▼
0x401C16CC  table[0x100+id] ; id 1 → 0x4061B004
        ▼
0x4061B004  (wValue>>8)==0x1C and pSR[0]==3 → 0x40645900
        ▼
0x40645900  service = pSR[1] ; pSR+4 → 0x401EFACC → wifi dispatcher
```

### 5.2 Link grades

| # | Link | Grade | Evidence |
|---|---|---|---|
| 1 | host USB → USBTARGET queue 1 | **UNKNOWN / runtime** | physical delivery, enumeration, host configuration; not claimed |
| 2 | USBTARGET task → `0x401BA030` | **DIRECT** | validated `USBTARGET_task_entry` `0x401BA2B8` (`0x401E0148` queue 1; `0x401BA030`); T-061/T-081 |
| 3 | `0x401BA030` → stub → `[target+0x2c]` | **INDIRECT-RESOLVED** | table at `0x401BA048`; types 7/10/12 → `0x401BA0AC`; stub reads `[0x40FC7B78+0x14]`; current target = 4 is runtime |
| 4 | `0x402E0EC4` → `0x401BC540` | **DIRECT** | `0x402E0EF4 ldr r3,=0x4032F874` (HID) vs `0x402E0F00 ldr r3,=0x401BC540` (UVC), `blx`; else branch |
| 5 | `0x401BC540` → `0x401E0EA0` | **DIRECT** | `0x401BCBD0 ldr r3,=0x401E0EA0`; `0x401BCBD4 blx r3`; args `(1, buffer, wLength)` |
| 6 | controller → buffer | **DATA FLOW** | transfer descriptor stores `buf, buf, len`; no ThreadX write |
| 7 | completion → `0x401BCD10` | **DIRECT** (re-entry event PROVISIONAL/runtime) | state 3 branch `0x401BC56C`; cached-setup reads; post |
| 8 | dispatcher id 1 → `0x4061B004` | **INDIRECT-RESOLVED** | registration `0x501/1`; setter arithmetic; dispatcher `[base+0x3FC+4*id]` |
| 9 | `0x4061B004` → `0x40645900` | **DIRECT** | `0x4061B078 bl 0x40645900`; guard `(r1>>8)==0x1C`, `[r2]==3` |
| 10 | `0x40645900` → `0x401EFACC` | **DIRECT** | `0x40645940 add r0,r4,#4`; `0x40645970 bl 0x401EFACC` |

**End-to-end static verdict:** the construction is reachable from the USB target
receive path; the host data stage is the request payload. The runtime USB delivery and
the target/mode gates are not claimed.

### 5.3 Runtime gates (not decided by the slice)

* **USBTARGET current index = 4** (`[0x40FC7B78+0x14]`). The registrar sets target 4,
  but the USB stack selects it at runtime.
* **HID/UVC selector** `[0x4138DD48] != 2` for the UVC branch. If this byte is 2, the
  same target calls the HID handler `0x4032F874` instead. The byte is outside the slice;
  its value is a runtime fact.
* **Retail boot gate** `0x40E38074` / `cmdTaskInit` (T-143 §7): without it the `Cmd`
  task and the default shell handler do not exist, so the EUC string is parsed but not
  dispatched.
* **Shell enable word** `[0x40FD1210+0x2AC]`: must be non-zero for the default handler
  `appBkCmd` to run (T-143 §3).

### 5.4 The concrete host request

The static predicates for the EUC lane are:

```
bmRequestType = class, OUT           (b0 & 0x60 == 0x20, b0 < 0x80)
bRequest      = 1 (SET_CUR)            → dispatch id 1
wValue high   = 0x1C                   → 0x4061B004 selects 0x40645900
wIndex        = 0x0503                 → 0x401BCD10 post gate (low 3, high 5)
wLength       > 0
data[0]       = 3                      → EUC marker
data[1]       = EUC service (e.g. 0x20 or 0xFF)
data[4..]     = NUL-terminated command string
```

The host controls every one of these bytes. The buffer is allocated once (0x10000 B)
and reused, so `wLength` must cover at least the 4-byte EUC header (marker `3`,
service, two reserved bytes) plus the NUL-terminated string; a shorter transfer would
leave stale bytes in the tail. This is the falsifiable predicate an independent
validator or a runtime USB capture can test.

---

## 6. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T148-C0** | Provenance: slice size/SHA-256, index SHA-256, `VA = 0x40000000+off`, decoder controls | **PASS** |
| **T148-C1** | The EUC dispatcher `0x401C16CC` indexes `[0x40FC84C0+0x3FC+4*id]`; `0x501/1` registers `0x4061B004`; `0x401C16B8` is the setter | **PASS** |
| **T148-C2** | `0x4061B004` calls `0x40645900` when `(wValue>>8)==0x1C` and `pSR[0]==3` | **PASS** |
| **T148-C3** | `0x40645900` reads `pSR[1]` as service and passes `pSR+4` to `0x401EFACC` for `0x20`/`0xFF` | **PASS** (cited T-143/T-145; re-asserted words) |
| **T148-C4** | The actual EUC post is `0x401BCD10`, with `pSR=[0x40FC7C0C+0xd8]` and id = setup `bRequest` | **PASS** |
| **T148-C5** | `0x401E1EB0` is not the EUC post: its index is guarded to `[0x90,0xDF]`, excluding id 1 | **PASS** (correction to T-143 §5.2) |
| **T148-C6** | `0x401BC540` receives the host OUT data stage into `[0x40FC7C0C+0xd8]` via `0x401E0EA0(1, buffer, wLength)` | **PASS** (DIRECT) |
| **T148-C7** | `pSR[1]` and `pSR+4` are host-supplied bytes of that data stage; ThreadX does not synthesize or overwrite them | **PASS-host-fed** (DIRECT read; DATA FLOW from the controller) |
| **T148-C8** | `USBUVC.BIN` is a 801-byte data resource, not the request constructor; the constructor is in the APP image | **PASS** (data-resource PROVISIONAL-strong; constructor location CONFIRMED) |
| **T148-C9** | The static path from the USBTARGET queue 1 to the EUC post exists; target 4, message types 7/10/12, `0x402E0EC4` else-branch | **PASS** (INDIRECT-RESOLVED) |
| **T148-C10** | The setup-cache writer at `+0xde..+0xe5` is located | **INCONCLUSIVE** (no immediate store; semantic mapping strong, writer UNKNOWN) |
| **T148-C11** | pSR is a fixed/internal request, not the host data stage | **FAIL** (contradicted by the pointer and the receive submission) |

---

## 7. Scoped negatives, alternatives, blind spots

**Negatives (with scope).**

1. *No instruction in the APP slice writes `[0x40FC7C0C+0xde..+0xe5]` with an
   immediate-offset store.* Searched every aligned `STR/STRB/STRH/STRD` immediate in
   the 14,910,464 B slice. Blind spots: computed pointers (`add` + register store),
   `STM`/`STRD` with a computed base, DMA by the USB controller, the USB core outside
   the 12-function budget, and code in other images.
2. *No literal word equals `0x40645900`; exactly one literal word equals
   `0x4061B004` (the registration pool `0x4061B144`).* Blind spots: computed
   `MOVW/MOVT`/`add pc` addresses, runtime-registered pointers, indirect calls.
3. *The five literal uses of `0x401C16CC` are exactly `0x401BA8CC`, `0x401BCB34`,
   `0x401BCD10`, `0x401E1780`, `0x401E1EB0`; no other LDR-literal pool word equals
   the dispatcher address.* Blind spots: computed/register calls, a second image.
4. *`0x401E1EB0` cannot index id 1.* The guard is arithmetic, not a heuristic:
   `(r1+0x70)&0xFF <= 0x4F` ⇔ `r1 ∈ [0x90,0xDF]`. Blind spot: a second registration
   of `0x4061B004` at an id in that range (none found; only the `0x501/1` literal).
5. *No execution of the loaded `USBUVC.BIN` observed at the three call sites; the
   return value is dead in the visible path.* Blind spot: the loaded blob's content and any later
   consumer outside the slice; the blob was not extracted.

**Alternatives considered.**

* *"`pSR` is a response buffer, not the data stage."* Excluded: `state = 3` is set only
  on the OUT path before `0x401E0EA0(1, buffer, wLength)`; the IN path posts direction
  0 and does not run the `0x401BCD10` branch.
* *"The EUC string is a canned internal command."* Excluded: the pointer is the receive
  buffer, and no ThreadX write occurs between the receive and `0x40645900`.
* *"`0x401E1EB0` is the EUC post because T-143 said so."* Excluded by the guard and the
  registration id arithmetic; `0x401E1EB0` is the personality post-out family.
* *"`USBUVC.BIN` contains the constructor."* Not supported: the in-slice `0x401BC540`
  path constructs the request from the setup/data stage; the `.BIN` is 801 B and its
  return value is dead in the visible path.
* *"The setup cache is a fixed template, so the dispatch gate is internal."* Possible
  for the *gate* (C10 INCONCLUSIVE), but it does not change the payload conclusion:
  `pSR[1]`/`pSR+4` are still the data-stage bytes.

**Blind spots carried forward.** Actual USB enumeration/delivery; the runtime value of
the HID/UVC selector `0x4138DD48`; the USBTARGET current index; the setup-cache writer;
computed/indirect calls; the loaded `USBUVC.BIN` content; other images (UPD, zImage,
Linux rootfs — all out of scope).

---

## 8. Single best next experiment

**Locate the writer of the 8-byte setup cache at `0x40FC7CEA..0x40FC7CF2`**
(= `[0x40FC7C0C+0xde .. +0xe5]`). It is the
last static link in the dispatch gate. The best bounded search is the USB core's
setup-packet path (`0x401B0000..0x401C0000`, plus the `0x4040xxxx` USB manager): look
for a copy of the 8-byte setup packet into `[UVC object+0xde]` (a `memcpy`/`STRD`/`STM`
with a computed base, or a USB-controller DMA descriptor). If it is the setup packet,
C10 upgrades from INCONCLUSIVE to DIRECT and the gate provenance is complete.

Secondary (and the independent-validation task): re-decode the two post sites
(`0x401BCD10`, `0x401E1EB0`) and the `0x401BC540` data-stage argument with an
independent decoder, confirming the `0x401BCD10`-vs-`0x401E1EB0` correction. A runtime
USB capture of the `SET_CUR` predicate in §5.4 is the decisive end-to-end experiment
but requires owner approval and is outside this static charter.

---

## 9. Handoff

* **Result and grade:** **PASS-host-fed** (static + data flow). The EUC request is the
  USB class OUT data-stage buffer; `pSR[1]` and `pSR+4` are host bytes. The second edge
  revives as a USB host path, subject to the runtime gates in §5.3.
* **New evidence:**
  1. The actual EUC post site is `0x401BCD10`; `0x401E1EB0` is a guarded personality
     post that cannot reach id 1 (correction to T-143 §5.2).
  2. `0x401BC540` (`vndr/usb_uvc.c`) submits the host data stage into
     `[0x40FC7C0C+0xd8]` with `0x401E0EA0(1, buffer, wLength)` and forwards the same
     pointer to the EUC dispatcher on completion.
  3. The USBTARGET queue-1 → `0x401BA030` → target 4 `+0x2c` → `0x402E0EC4` →
     `0x401BC540` path, with the HID/UVC selector at `0x4138DD48`.
  4. `USBUVC.BIN` is a 801-byte `A:\RO_RES` resource; the three load sites leave
     the pointer dead in the visible path; the constructor is in the APP image.
* **Remaining uncertainty:** the setup-cache writer (`+0xde..+0xe5`); the runtime
  USB delivery/target/mode; the retail boot gate and shell enable word.
* **Reproducible artifacts:** `scripts/disassembly/t148_usbuvc_request.py` (**279
  PASS, 0 FAIL**, deterministic, fail-closed on slice/index SHA-256); this report.
  No firmware component was extracted or committed.
* **Failures encountered:** none blocking. One mechanical self-correction during
  analysis: the `0x401BC540` call at `0x402E0EF8` is the **HID** branch
  (`0x4032F874`), not the UVC branch; the UVC branch is the `else` at `0x402E0F00`.
  The script and §5 reflect the corrected branch.
* **Single best next experiment:** locate the `+0xde` setup-cache writer (above).
* Nothing is promoted; independent validation is T-149's, separately chartered.
