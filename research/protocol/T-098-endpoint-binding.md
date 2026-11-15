# T-098 — Resolving the personality-4 bulk-OUT endpoint binding (X half 2.00 APP)

**Task:** T-098, fresh investigator. **Question (bounded):** which endpoint(s) does USB mode 4
(APITEST / vendor-boot) configure, which configured endpoint does `halusbBulkDataRx` drain, and
does mode 4's configuration therefore include the drained endpoint?

**Mode:** offline, read-only static analysis of the approved APP slice only. No execution, no
emulation, no device/USB interaction, no extraction, no network, no REA, no legacy playground.
`firmware/original/` was not opened or modified. No Notion reads or writings. Prior reports
(T-040/T-042/T-070/T-081/T-092/T-095) were read as *claims*, not authority; every load-bearing
value below is re-derived from raw words by this task's own decoders.

**Outputs (only):** this file; `scripts/disassembly/t098_lib.py`, `t098_probe{1..12}.py`,
`t098_verify.py` (**96 checks, 0 failures, exit 0**).

## 0. Result

| # | Success criterion | Verdict |
|---|---|---|
| **S1** | Endpoint(s) configured in mode 4, from device instructions, with exact words | **PASS** — mode 4 selects descriptor set **A** (`0x40D77E14`); its config descriptor (`0x40D77E26`, `wTotal=167`, 3 interfaces) declares **EP2 IN bulk mps 64, EP3 OUT bulk mps 64, EP4 IN int mps 8**, plus iso EP1 altsettings, EP6 iso, EP7 int |
| **S2** | Which configured endpoint `halusbBulkDataRx` drains | **PASS** — **EP3, OUT direction**. The routine hard-selects EP3 (one-hot `0x10` written to `[0x10005000+0x310]`) and drains the EP3 FIFO port `+0x208`; the descriptor says EP3 = `0x03` (OUT) |
| **S3** | Consequence for mode 4 | **PASS** — mode 4's own configuration **includes EP3 OUT bulk**, so a host bulk-OUT to EP3 in that personality is delivered to the buffer the caller passed (the loader's `dst`/`pispBuf`). The drained endpoint is **not** exclusive to another personality |

In one line: **`halusbBulkDataRx` is statically bound to USB endpoint 3 (OUT, bulk, 64-byte max
packet), and mode 4's served configuration descriptor declares that exact endpoint.** The
bulk-OUT/`pispBuf` attribution that T-092 §5 left as "the first missing link" is resolved on the
device side.

**Correction to T-092 §8.1 framing** (not to any of its grades): the two named anchors were
mis-characterised.
* `0x401E06CC` is **not a table**. It is the inline **literal pool** of `0x401E024C`; the 17
  consecutive dwords are each loaded by a nearby `ldr rK,=...` and passed to
  `0x40008F28(id, handler)`, which stores `handler` at `table[id]` in `0x40E48D5C` (RAM, outside
  the slice). No code reads `0x401E06CC` as an indexed table (zero literal refs to the base).
* `0x401DFE4C` / `0x401DFE88` are **event-notify wrappers**, not USB-core init: each loads a
  buffer pointer from `0x40FD0D10+{0,4}` and, if non-NULL, calls `0x40026F00(buf, arg0, arg1)`.
  They configure no endpoint.

## 1. Input, mapping, tools

| Item | Value | Verified |
|---|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`) | opened `rb` |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed at load; aborts on mismatch |
| Mapping | `f = VA - 0x40000000`; `orig(APP) = f + 0x8FE3D20` | **PROVISIONAL** T-042 link mapping; no physical claim |
| Decoder | hand A32 decoders in `scripts/disassembly/t098_lib.py` (mov/cmp/add-sub immediate, LDR-literal, B/BL/BLX-imm incl. H=0, LDR/STR imm, CP15 fields) | `python3 scripts/disassembly/t098_lib.py` -> **15 checks, exit 0** |
| Capstone | 5.0.7, **printing only**; no assertion depends on it | - |

All ranges are end-exclusive `[start,end)`.

Self-tests in `t098_lib.py` caught two of my own decoder defects before any claim was written:
data-processing-immediate was tested at bits `27:26 == 01` instead of `== 00` (`mov r0,#4` failed),
and the CP15 test used `(word>>9)&7` instead of the real field layout. Both fixed; the harness
re-run. The rotation, `+8` PC base, `BLX(imm)` `+2` rule and the one-hot encodings are separately
asserted in `t098_verify.py`.

## 2. S1 — what mode 4 configures

### 2.1 The descriptor-set selector branches on the active USB target index

```
401B928C  E92D4008  push {r3,lr}
401B9290  E59F3064  ldr  r3,=0x40FC7B8C        ; pool slot 401B92FC = 40FC7B8C
401B9294  E5D33000  ldrb r3,[r3]               ; r3 = active target index
401B9298  E3530004  cmp  r3,#4
401B929C  979FF103  ldrls pc,[pc,r3,lsl #2]    ; jump table at 401B92A4
401B92A0  EA00000C  b    0x401B92D8             ; default: log, return 0
   table (5 words, re-derived): 401B92B8 401B92F4 401B92C0 401B92C8 401B92D0
401B92B8  E59F0040  ldr r0,[pc,#0x40] -> pool 401B9300 = 40D77E14   ; case 0
401B92F4  E59F0020  ldr r0,[pc,#0x20] -> pool 401B931C = 40D78157   ; case 1
401B92C0  E59F003C  ldr r0,[pc,#0x3C] -> pool 401B9304 = 40D781D7   ; case 2
401B92C8  E59F0038  ldr r0,[pc,#0x38] -> pool 401B9308 = 40D78257   ; case 3
401B92D0  E59F0034  ldr r0,[pc,#0x34] -> pool 401B930C = 40D78A57   ; case 4
   each arm ends `E8BD8008 pop {r3,pc}`
```

`0x40FC7B8C` **is** `0x40FC7B78 + 0x14` — the byte written by `set_active_target`
(`0x401B9FFC = E5C34014` `strb r4,[r3,#0x14]`, `r3 = 0x40FC7B78`) with `r4 = map[mode]`
(T-081 lineage, re-asserted here: `map` at `0x40B74837` = `FF 03 01 02 00 01 04`; mode 4 -> 0).
So **mode 4 / APITEST selects case 0 -> descriptor set A at `0x40D77E14`.**

The selector is called from four sites in the GET-DESCRIPTOR / set-configuration paths
(`0x401B9378`, `0x401B9728`, `0x401B988C`, `0x401B9AB4`); the config branch
(`0x401B98C0 -> 0x401B9A58 -> 0x401B99B4 -> 0x401B9320`) returns `set + 0x12` as the descriptor
pointer, and the other-speed/device branches go through the same selector. The descriptor sets are
**live**, not dead copies: `0x401B9480` writes `idVendor` at `set+8` for **all five** sets
(`+0x8, +0x34B, +0x3CB, +0x44B, +0xC4B` — each exactly `set_n + 8`), and `0x401B9704` patches
`setB+0x363/+0x364` (interface class/subclass of set B). Five sets are addressable, so set A is a
served template.

### 2.2 Mode 4's configuration descriptor (set A), decoded as data

```
40D77E14  12 01 00 02 00 00 00 40 AD 2A 00 65 00 01 01 02 00 01
          DEVICE  bcdUSB=0x0200  class 0/sub 0/proto 0  EP0 mps 64
                  idVendor=0x2AAD  idProduct=0x6500  bcdDevice=0x0100
40D77E26  09 02 A7 00 03 01 00 C0 32      CONFIG   wTotal=167  nIf=3  bCfg=1  attr=0xC0  100 mA
40D77E2F  09 04 00 00 01 FF 00 00 00      INTERFACE 0  alt 0  1 EP  class 0xFF (vendor)
40D77E38  07 05 87 03 08 00 01            ENDPOINT 0x87 IN  ep7 interrupt  mps 8
40D77E3F  09 04 02 00 01 FF 00 00 00      INTERFACE 2  alt 0
40D77E48 ... 40D77EA8                    ENDPOINT 0x81 IN ep1 isochronous, alt 0..6,
                                          mps 0 / 128 / 384 / 512 / 2688 / 2816 / 2944
40D77EAF  09 04 05 00 03 FF 00 00 00      INTERFACE 5  alt 0  3 EP  class 0xFF (vendor)
40D77EB8  07 05 82 02 40 00 00            ENDPOINT 0x82 IN  ep2 BULK  mps 64
40D77EBF  07 05 03 02 40 00 00            ENDPOINT 0x03 OUT ep3 BULK  mps 64   <-- drained EP
40D77EC6  07 05 84 03 08 00 01            ENDPOINT 0x84 IN  ep4 interrupt mps 8
40D77ECD  09 04 03 00 01 01 01 00 00      INTERFACE 3  (class 1 = audio, CS descriptors follow)
40D77EF4 ... 40D78033                    INTERFACE 4 alts 0..N, ENDPOINT 0x86 IN ep6 iso (16..112)
```

Walked byte-by-byte from `0x40D77E26`; the `wTotalLength` of 167 is consumed exactly, each
descriptor's `bLength` chains to the next. `t098_verify.py` asserts the header bytes, `wTotal`,
`nIf`, the EP2/EP3 descriptors (address, attribute, mps) and that EP3 is the only OUT bulk EP in
the set.

For the S3 comparison, the other statically complete sets are:

| idx | set | device `idProduct` | interface | endpoints |
|---|---|---|---|---|
| 0 | `0x40D77E14` (mode 4) | `0x6500` | 3 interfaces, vendor `0xFF` | 0x87 IN int, 0x81 IN iso, **0x82 IN bulk, 0x03 OUT bulk**, 0x84 IN int, 0x86 IN iso |
| 1 | `0x40D78157` (mode 2 MSDC) | `0x6501` | 1 interface, class `0x08/0x06/0x50` (MSC) | **0x82 IN bulk, 0x03 OUT bulk** |
| 2 | `0x40D781D7` (mode 3 SIDC) | `0x6502` | 1 interface, class `0x06/0x01/0x01` (PTP) | **0x82 IN bulk, 0x03 OUT bulk**, 0x84 IN int |
| 3 | `0x40D78257` (mode 1 PCCAM) | `0x6503` | - (config descriptor not static; see §5) | - |
| 4 | `0x40D78A57` (mode 6, unreachable) | `0x6503` | - (same) | - |

So EP2-IN / EP3-OUT bulk is the common bulk pair across the personalities that have a static
config; it is **not** an exclusivity marker for another personality.

## 3. S2 — which configured endpoint `halusbBulkDataRx` drains

`0x40056798` takes `(dst, len)` and no endpoint argument (T-092/T-095, re-confirmed). The endpoint
is nevertheless **hard-coded in its register programming**:

```
400567C8  E59F32E0  ldr  r3,=0x10005000
400567CC  E3A02010  mov  r2,#0x10
400567D4  E5C32310  strb r2,[r3,#0x310]     ; *** EP select = 0x10 ***
400567E4  E5D31008  ldrb r1,[r3,#8]         ; EP status bitmap
400567E8  E20110EF  and  r1,r1,#0xEF        ; clear bit4 (0x10) -> EP3's status bit
400567EC  E5C31008  strb r1,[r3,#8]
...
4005681C  E5C32304  strb r2,[r3,#0x304]     ; EP3 transfer arm
40056828  E3833010  orr  r3,r3,#0x10        ; EP3 bit in [..+0x300]
400568A0  E5D31208  ldrb r1,[r3,#0x208]     ; *** EP3 FIFO port (OUT) ***
400568A4  E7C61002  strb r1,[r6,r2]         ; -> dst[i]
```

Two independent, mechanically-verified encodings put this on EP3:

1. **Select-value encoding `1<<(ep+1)`.** `0x40056220(ep)` maps ep 0/1/2/3 to `2/4/8/0x10` and
   writes the result to `[+0x310]`:
   `0x4005623C E3A02002`, `0x40056244 E3A02004`, `0x4005624C E3A02008`, `0x40056254 E3A02010`,
   store `0x4005625C E5C32310`. The same encoding appears in the flush routine `0x400560A0`
   (`r0==3 -> mov r3,#0x10` at `0x400560C4`, `strb r3,[r4,#0x310]` at `0x400560C8`; `r0==2 ->
   #0x08` at `0x400560F8`; `r0==4 -> #0x20` at `0x4005612C`) and in the acquire routine
   `0x40056164` (`E3A04008` / `E3A04010` for 2 / 3). `0x10` => **endpoint 3**.
2. **FIFO-port encoding `0x200 + 4*(ep-1)`.** EP0 -> `+0x200` (`0x40056020 E5C3C200`),
   EP2 -> `+0x204` (`0x40056BDC E5C0C204`, after `mov r2,#8` / `strb r2,[+0x310]`),
   EP3 -> `+0x208` (above), EP4 -> `+0x20C` (`0x400563B4 E3A02020` + `0x400563D8 E5C7220C`),
   EP5 -> `+0x210` (`0x400564D0 E3A02040` + `0x400564F4 E5C82210`). `+0x208` => **endpoint 3**.

The direction is settled by the descriptor: EP3 is `0x03` (OUT), EP2 is `0x82` (IN).
**Alternative reading checked and excluded:** if the select code were `1<<ep` rather than
`1<<(ep+1)`, the drained code `0x10` would be EP4 — but the descriptor declares EP4 as an IN
interrupt endpoint (`0x84`, mps 8), which cannot be the target of an OUT FIFO drain. The
`1<<(ep+1)` reading is the only one simultaneously consistent with (i) the four helper functions
that use it, (ii) the FIFO-port stride `0x200+4*(ep-1)`, and (iii) the declared directions. The sibling
routine in the same pool, `0x40056AC0`, selects `0x08` (= EP2) and **writes** the FIFO at `+0x204`
— i.e. it is the IN/transmit path. The two routines are therefore not "two bulk endpoints of
unknown direction"; they are the EP2-IN and EP3-OUT pair, and `halusbBulkDataRx` is the EP3-OUT
one.

**Callers (anchor check).** The loader's consumer `0x401DF9CC` loads `0x40056798` through the
literal at `0x401DF9E0 -> 0x401DFA7C` and calls it with `(buf, len)`, i.e. it bypasses the
endpoint-index wrapper. The wrapper `0x401E0F98` (`cmp r3,#2` ... `cmp r3,#3`, pools
`0x401E0FE8 = 0x40056AC0`, `0x401E0FEC = 0x40056798`) is called only from seven sites in the
`0x402E05D4-0x402E0BF0` cluster — the mode-2 MSDC handler — **none** inside the loader window
(`0x401E0000-0x401F0000`). Its index 2/3 is the same endpoint numbering as `0x400560A0`'s
argument, so T-040/T-042's "EP2/EP3 dispatcher" reading is corroborated: the index is an
*endpoint number*, not a direction code.

**Negative controls exercised (all in `t098_verify.py`):** EP2 is IN (`0x82`) and must not be
counted as the OUT drain — it is not; the transmit routine's bit is `0x08`, not `0x10`; the
mode-4 arm really passes 4 (`0x40523650 E3A00004`) into `0x4038D6D0` (recomputed target) rather
than merely logging; set B's interface class is `0x08` (MSC) and set A's interface 5 is `0xFF`,
so the sets are distinguishable; the selector's default arm (`idx>4`) logs and returns 0.

## 4. S3 — consequence for mode 4

Mode 4 (active index 0) serves descriptor set A, whose interface 5 declares **EP3 OUT, bulk,
`wMaxPacketSize` = 64**. `halusbBulkDataRx` drains exactly EP3 OUT. Therefore:

* **In personality 4 the drained endpoint is part of that personality's own configuration.** A
  host bulk-OUT transfer to EP3 is the transfer class the receive routine services, and its bytes
  land in the caller-supplied buffer — for the `0x4F1/0x4F7` loader paths, the `dst`/`pispBuf`
  that `halusbBulkDataRx` receives as argument 0 (`0x400567C0 E1A06000 mov r6,r0`;
  `0x400568A4 E7C61002 strb r1,[r6,r2]`).
* The "abandonment-trigger" reading — that the drained endpoint exists only in a *different*
  personality — is **not supported**: EP3 OUT bulk is declared by mode 4's own descriptor and by
  the MSDC and SIDC sets as well. Nothing in the slices makes EP3 exclusive to another mode.
* What remains *outside* the slices is not the endpoint binding but runtime file content and RAM
  parameters (§6).

## 5. The descriptor-blob question (`USBUVC15.BIN`, `USBHIDE.TXT`)

* `USBUVC15.BIN` has **zero literal references** anywhere in the slice (whole-image LDR-literal
  scan). Its name occurs once as an isolated string at `0x40B57EE7`. There is no in-slice code
  that loads it; it is a runtime resource, not consulted for the endpoint topology traced here.
* `USBHIDE.TXT` (`0x40C03C71`) is loaded by the personality arms — mode 4 at
  `0x40523644 ldr r1,=USBHIDE.TXT` / `0x40523648 mov r0,#0x50` / `0x4052364C bl 0x4015CA94`
  (after `0x40523640 bl 0x4038D764` = USB stop, before `0x40523654` = mode 4). Resource id `0x50`
  dispatches (`0x4015CB74 sub r3,r5,#2; cmp #0x52; ldrls pc` — entry for 0x50 at
  `0x4015CCBC = 0x4015CDBC`) to:
  ```
  4018B960  E92D4008  push {r3,lr}
  4018B964  E1A01000  mov  r1,r0
  4018B96C  E59F300C  ldr  r3,=0x40008B8C (memcpy)
  4018B970  E59F000C  ldr  r0,=0x40D7369C
  4018B974  E12FFF33  blx  r3                ; memcpy(0x40D7369C, content, 0x40)
  ```
  i.e. **`USBHIDE.TXT`'s content replaces a 64-byte path buffer** whose static content is
  `"A:\RO_RES\USBSTR.TXT"`. The descriptor-settings parser `0x4018B988` is invoked with that buffer
  by the USB-connect handler at `0x401E0D5C` (that site and `0x4018B970` are the only literal users
  of `0x40D7369C`), and it writes only identity/string fields — the one descriptor write it performs
  is `blx 0x401B9480` at `0x4018BA70`, the `idVendor` setter of §2.1. So `USBHIDE.TXT` **selects an
  alternate settings file; it cannot add or remove endpoints.** Its *content* is a runtime file and
  is not in the slice — named as such, not invented. (Bounded: this rests on the resource-0x50 arm
  and the parser's descriptor writes; a computed-base writer inside the parser is a stated blind
  spot, though the parser's key vocabulary as recorded by T-067/T-092 is VID/PID/string-only.)
* Sets 3 and 4 (`0x40D78257`, `0x40D78A57`) carry a **device descriptor only**; their config
  descriptor is not present as static bytes at `set+0x12` (the byte there is `0x00`). That is where
  a runtime-supplied descriptor (plausibly `USBUVC15.BIN`, for the PCCAM/UVC personality) would be
  required. Mode 4 is **not** in that position — its config is static.

## 6. What is still runtime state, stated exactly

1. **`0x40E4E818`** — the USB parameter block read by `halusbBulkDataRx` for the chunk unit
   (`ldrh r4,[0x40E4E818+4]` at `0x400567A8`) — is at `f = 0xE4E818`, **beyond the slice end
   (`0xE38400`)**: BSS/RAM. Its *value* is not in the slice; `0x40055E04` shows it is filled with
   `0x200` or `0x40` from `[0x10005000+0x110]&1` (high-speed detect) and mirrored to
   `0x40E4E818+2` and the caller's buffers. This affects the *unit*, not the endpoint.
2. **`0x40D64E64`** (in slice: `01 01 01 03 ...`) supplies the PIO/DMA/direction mode bytes
   (`+2`, `+3`) — runtime configuration, endpoint-independent.
3. **Whether EP3 is *enabled* in the controller at the moment of the `0x4F7` receive** is not
   traced to an instruction: the slices contain the descriptor declaration and the receive
   routine's own select/arm sequence, but I did not trace the per-EP enable writes performed at
   configuration time (`0x401B9718`/`0x401B9320` path). This is an *enable-state* question, not an
   endpoint-identity question, and it is the natural T-099 boundary.
4. `USBUVC15.BIN` / `USBHIDE.TXT` / `USBSTR.TXT` **file contents** — runtime filesystem artifacts,
   absent from the slice.

## 7. Function index (this task's slice)

| Address | Tentative role | Key evidence | Confidence | Xrefs |
|---|---|---|---|---|
| `0x401B928C` | USB descriptor-set selector on the active target index | `ldrb`/`cmp #4`/`ldrls pc`, 5-arm table, 5 pools | high | 4 call sites |
| `0x401B9320` | per-set config bookkeeping (bConfigurationValue, bNumConfigurations) | `ldrb [r0,#0x11]`, `strb r6,[r0,#0x17]`, loop over selector | medium-high | 2 |
| `0x401B9480` | `idVendor` setter for all five descriptor sets | `strh r0,[r3,#8]` + `+0x34B/+0x3CB/+0x44B/+0xC4B` | high (mechanism) | via `0x4018B988` |
| `0x401B9704` | set-B interface class/subclass patcher | `strb r0,[r3,#0x363]`, `strb r1,[r3,#0x364]` | medium | - |
| `0x4018B960` | `USBHIDE.TXT` (resource 0x50) handler -> 64-byte path buffer | `memcpy(0x40D7369C,...)`, `0x40D7369C` = `"A:\RO_RES\USBSTR"` | high | 1 (`0x4015CDBC`) |
| `0x400560A0` | per-endpoint flush/reset `(ep, flag)` | ep 3->bit 0x10, 2->0x08, 4->0x20 into `+0x310` and `+8` | high (encoding) | via wrapper `0x401E1014` |
| `0x40056164` | per-endpoint acquire/wait `(ep)` | bits 2/8/0x10 in `+0x320`; polls | medium-high | 5 literal |
| `0x40056220` | FIFO-port select `(ep)` -> `[+0x310]` | 0/1/2/3 -> 2/4/8/0x10 | high | 4 literal |
| `0x40056798` | bulk-OUT receive on **EP3** `(dst,len)` | select `0x10`, FIFO `+0x208`, dst store | high | 6 literal users |
| `0x40056AC0` | bulk-IN transmit on **EP2** `(src,len)` | select `0x08`, FIFO `+0x204` writes | high | pool + wrapper |
| `0x40055E04` | bulk packet-size / high-speed select `(a,b)` | `[+0x110]&1` -> 0x200 / 0x40 into `0x40E4E818+2/+4` | high | 4 literal |
| `0x401E024C` | USB class-buffer init + handler registration | allocs, `0x40008F28(id,handler)` x17, `0x40FD0D10` slots | medium-high | 1 (`0x4038D7CC`) |
| `0x40008F28` | `register_handler(id, fn)` | `str r7,[base+id*4+8]`, `base=0x40E48D5C`, ID->IRQ-enable bit | medium-high | many |
| `0x401DFE4C/88` | event-notify wrappers over `0x40FD0D10+{0,4}` | `ldr r0,[slot]`; if!=0 `blx 0x40026F00` | high (mechanism) | 3 + 2 |

Names are labels for this report; only the instruction evidence is claimed.

## 8. Stop reason and handoff

**Stop reason: S1, S2 and S3 are all answered.** No further work is required to know which
configured endpoint the receive routine drains and whether mode 4's configuration contains it. I
did not extend into (a) the controller-level per-EP enable sequence at configuration time,
(b) other personalities' receive paths, (c) host-side descriptor negotiation, or (d) the audio/iso
interfaces of set A.

**What T-099 must re-derive** (suggested independent validator scope):
1. The selector switch: `0x401B9290` pool -> `0x40FC7B8C`, `cmp #4`, table `0x401B92A4` =
   `[0x401B92B8, 0x401B92F4, 0x401B92C0, 0x401B92C8, 0x401B92D0]`, and each arm's `ldr`/`pop`
   resolving to `0x40D77E14 / 0x40D78157 / 0x40D781D7 / 0x40D78257 / 0x40D78A57`.
2. That `0x40FC7B8C == 0x40FC7B78+0x14`, that `0x401B9FFC = E5C34014`, and that the map at
   `0x40B74837` gives mode 4 -> 0.
3. The descriptor walk of `0x40D77E26` (wTotal 167, the EP2 `0x82` and EP3 `0x03` descriptors at
   `0x40D77EB8` / `0x40D77EBF` with bytes `07 05 82 02 40 00 00` / `07 05 03 02 40 00 00`).
4. `0x400567CC/0x400567D4` (select `0x10`) and `0x400568A0` (FIFO `+0x208`), plus the encodings
   `0x4005623C..0x40056254` (2/4/8/0x10) and the port trio `+0x204/+0x20C/+0x210`.
5. That `0x401E0F98`'s seven callers all lie in `0x402E05D4-0x402E0BF0`, and that the loader's
   consumer uses the literal at `0x401DF9E0` (pool `0x401DFA7C = 0x40056798`).
6. That `0x4018B960` memcpys to `0x40D7369C`, that this buffer's static content is
   `"A:\RO_RES\USBSTR.TXT"`, and that the parser's only descriptor write is `0x401B9480` (idVendor).

**Artifacts / reproduce**
```
shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
python3 scripts/disassembly/t098_lib.py       # 15 self-tests, exit 0
python3 scripts/disassembly/t098_verify.py    # 96 checks, 0 failures, exit 0
python3 scripts/disassembly/t098_probe9.py    # descriptor sets + selector table
python3 scripts/disassembly/t098_probe3.py    # both bulk routines, full disassembly
```

**Next smallest experiment (offline, zero device risk):** trace the configuration-time enable of
EP3 in mode 4 — the `0x401B9718 -> 0x401B9320 -> 0x400562D4/0x4005626C` path plus the
`[0x10005000+0x8]` / `+0x300` writes it produces — to state the controller-level EP3 enable as a
DIRECT instruction fact rather than an inference from the descriptor. That closes §6 item 3 and is
the last device-side static link before the USB-payload route needs runtime/observation evidence.
