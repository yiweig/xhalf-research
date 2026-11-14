# T-092 — USB reachability of the APP-side loader (X half 2.00 APP)

**Task:** T-092, Investigation A (fresh investigator; sibling T-093 not read).
**Question:** can the *existing* main application receive owner-controlled bytes over its
normal USB interface, place them in executable RAM, and transfer control — and what are the
exact prerequisites for reaching the application-side loader, as a byte-level protocol model?
**Mode:** offline, read-only static analysis. Nothing executed or emulated (host or firmware);
no device/USB interaction; no payload built or transmitted; no extraction; `firmware/original/`
read-only (hash re-verified before and after); REA **not** used (no target opened); no Notion
calls or writes. T-093's work was not opened.

**Outputs (only):** this file; `scripts/disassembly/t092_lib.py`, `t092_probe.py`,
`t092_xref.py`, `t092_modes.py`, `t092_modes2.py`, `t092_verify.py`.

## 0. Result in one paragraph

The vendor request surface that contains the loader is the **slot-0 handler `0x401E1280`**,
reached only when the USB personality index is 0, which the mode setter produces only for
**mode 4 (`SP5K_USB_MODE_APITEST`)**. Mode 4 is *not* a calibration-only or service-only state:
the slice contains **13 immediate `sp5kUsbModeSet(4)` sites plus one argument-passing entry**,
and they include ordinary UI paths (a conditional branch inside `UIMode_CameraStart`
`0x40517B1C`; the UI mode-0x7000 entry `0x405C88C4`, adjacent to the `UIMode_UsbMassCreate`
handler; seven UI/`ClbtMode` event handlers in the `0x404D5xxx–0x404DAAxx` cluster) as well as
debug-console commands (`usbt`, `usbms`, `clbt usb`) and the calibration entry. Only the
calibration entry, the `clbt` command handler and one `Deb_System` sibling case contain
COLDDATA.BIN write calls; the ordinary UI mode-4 branches do not (scoped, direct-call census).
Inside personality 4 the device parses a plain 8-byte setup packet, arms a state machine when
`bmRequestType[7]==0` **and wLength≠0**, and executes the request on a later dispatcher entry:
`bRequest 0xFD` with `wIndex` in `0x4F1..0x4F7` lands in the loader family. `0x4F7` takes a
12-byte control-OUT payload `{dst, len, bootAddr}`; the device then performs a **host-directed
bulk receive** `halusbBulkDataRx(dst,len)` and, on a later queue-1 event, runs the boot handoff
that copies `dst→bootAddr` and `blx`es it. There is **no magic, checksum, signature, nonce or
host authentication** anywhere on that path; the only constraints are structural (state,
direction bit, non-zero length, request/index values) plus DRAM address/alignment checks inside
the receive routine. The first missing link is not on the device side: it is the **transfer
attribution of the bulk bytes** — nothing in the slice ties the host's post-command bulk write
to the FIFO/DMA channel that `0x40056798` drains.

**Verdicts (task convention):**

| Claim | Verdict |
|---|---|
| The loader's **device-side** prerequisites are identified at instruction level (personality, request envelope, data stages, placement constraints, handoff) | **PASS** |
| The loader personality is reachable **without** the calibration entry and without persistent firmware modification | **PASS** for "a non-calibration mode-4 selector exists" (§3 paths 2, 3, 5 and conditional 4); **PROV** for "reachable by plugging in a cable with no user action" (`UIMode_CameraStart` bit identity, §8.2) |
| The vendor family `0x4F1..0x4F7` enforces any host authorization/signature | **FAIL (contradicted by design)** — no such check exists in the traced windows |
| Host-controlled bytes are demonstrably the bytes the loader places in executable RAM, end to end | **INCONCLUSIVE** — first missing link in §5 |

## 1. Input, mapping, tool

| Item | Value | Verified |
|---|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`) | opened `rb` |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | recomputed at load, aborts on mismatch |
| Original | `firmware/original/2.00/FPUPDATE.DAT` SHA-256 `3c1c6629…55d68` | recomputed |
| Mapping | `f = VA − 0x40000000`; `orig(APP) = f + 0x8FE3D20` | **PROVISIONAL** T-042 link mapping, no physical claim |
| Decoder | `scripts/disassembly/t092_lib.py` (hand A32 decoders) + Capstone 5.0.7 for *printing only* | `t092_verify.py` → **204 checks, 0 failures, exit 0** |
| Capability | no decompiler, no emulator, no REA | — |

Every cited word is asserted in `t092_verify.py`; decoders are self-tested there against known
words before use (three of my own decoder bugs were caught this way and fixed, §6).

All ranges end-exclusive `[start,end)`.

## 2. The device-side protocol model (graded)

Grades: **VXB** = validated from X half bytes (instruction-level in this slice);
**VHA** = validated from host artifact (T-067's sealed account, not re-derived);
**SC** = structurally compatible; **PROV** = provisional; **UNK** = unknown;
**CONTRA** = contradicted.

| # | Element | Evidence (X half bytes) | Grade |
|---|---|---|---|
| P1 | Personality index → queue-1 handler | `ldrb r1,[0x40FC7B78+0x14]` @`0x401BA0B0`; `ldr r3,[r3,#0x2c]` @`0x401BA0B8`; type 7/10/12 → stub `0x401BA0AC` (table `0x401BA048`: entries 7/10/12 all `0x401BA0AC`) | **VXB** |
| P2 | Slot 0 = `0x401E1280` | persistence pool `0x401E2138 = 0x401E1280` (single dword occurrence); registrar `0x401E2104` passes `r0=0`, `r2=0x401E1280`, `r1=0x401E122C`; registered at boot from `0x400F888C` | **VXB** (registration *given init*; init entry gated by `byte[0x40E38074]`, T-082 §4) |
| P3 | mode → index map | `sp5kUsbModeSet` `0x4038D6D0`: memcpy 7 B from `0x40B74837`, `ldrb r0,[sp+mode]`, `bl 0x401B9FCC`, which stores `strb r4,[0x40FC7B78+0x14]` @`0x401B9FFC`; map bytes `FF 03 01 02 00 01 04` | **VXB**; "only mode 4 → 0" is scoped to the setter path — the byte has 5 proven writers, none writing 0 on a reachable path (T-082 §1) |
| P4 | Personality 4 = vendor/APITEST | arm 4 `0x4052363C` logs `"SP5K_USB_MODE_APITEST!!\n"` (`0x40BC91DB`), loads `USBHIDE.TXT` (via `0x4015CA94`), `mov r0,#4; bl 0x4038D6D0` @`0x40523650/54`; does **not** start USB itself | **VXB** |
| P5 | Queue-1 dispatch requires, and is entailed by, idx 0 | P1–P4; state byte `0x40D79B21` referenced only inside `[0x401E1234,0x401E1F1C)` (T-082 §3) | **VXB (conditional-entailed)** |
| R1 | Setup-packet field consumption (device) | state-2 parser `0x401E12C0–0x401E1374`: byte0→r4, byte1→r6, `b2|b3<<8`→sl, `b4|b5<<8`→r5, `b6|b7<<8`→r8; the 8 header bytes are also copied to `[+5..+0xC)`; fields stored at `+0xD=b0`, `+0xE=b1`, `+0x10`, `+0x12`, `+0x14` | **VXB** |
| R2 | Arming condition | `ldrsb r2,[byte0]; bge 0x401E17C8` → **bit7 of byte0 == 0** (host-to-device); `cmp r8,#0; bne 0x401E19A4` → **wLength ≠ 0**; arming block sets state←3 (`strb r2,[r3]` @`0x401E19B0`, `r2=3`) and calls the shim with `op=1`, `(buf=[+0], len=wLength)` | **VXB** |
| R3 | No request check at arming; request executed later | state 3 re-reads `+0xE` (bRequest) and `+0x12` (wIndex) from the stored header (`0x401E19C8/0x401E19D4`) and dispatches `0x21/0x25/0x27/0x76/0x78/0x79/0xB0/0xFA/0xFD` (`0x401E19E8–0x401E1A3C`) | **VXB** |
| R4 | Loader family selector | `cmp r1,#0xFD` @`0x401E1A34`; `sub r6,#0x4f0 / sub #1 / cmp #6 / ldrls pc` @`0x401E1B4C–1B58`; table `0x401E1B60`: `0x4F1,0x4F2,0x4F3,0x4F4,0x4F5,0x4F6,0x4F7` → `0x401E1B7C,1BA0,1BB4,1CA8,1CE4,1DA8,1D20` | **VXB** |
| R5 | Control-OUT payload delivery to `[+0]` | `op=1` installs `{buf,buf,len}` into the control descriptor (`0x401DF64C–678`); the EP0 state machine drains the FIFO with `0x40056048(buf,&len)`, which reads a **u16 count at `0x10005000+0x410`**, clamps it to the remaining size, stores it, and byte-copies `count` bytes from **`0x10005000+0x200`** into the buffer (`0x40056084/88`); completion tests `got vs expected` (`0x401DF73C`) and decrements the remainder (`0x401DF770`) | **VXB** for the device drain; **UNK** that the host's control data stage is what arrives (T-067 transport placement INCONCLUSIVE) |
| C1 | `0x4F7` field mapping | early stores `+0x28=u32(payload+0)`, `+0x2c=u32(payload+4)` (`0x401E1B20/1B30`, skipped only for `0x4F4/0x4F5`); `+0x3c=u32(payload+8)` (`0x401E1D74`, log `"boot Addr = %x\n"`); log `"dramFWUpDnAddr: 0x%x, size:%d\n"` | **VXB** |
| C2 | `0x4F7` trigger | `blx 0x401E0EA0` with `op=3`, `r1=+0x28`, `r2=+0x2c` @`0x401E1D84–1D94`; then state←6 (`0x401E1DA0`), `b 0x401E1F18` (state not reset because ≠3) | **VXB** |
| C3 | `0x4F1` size | `+0x2c = u32(payload+12) << 8` (`lsl r2,r0,#8` @`0x401E1B8C`, shift field verified = 8); `+0x3c` untouched | **VXB**; equality with a host `count×256` only under the shipped 256-byte unit (**VHA**, T-068) |
| C4 | `op=3` → type 9 → `USBCONTROL` | op table `0x401E0EDC`: `[3]=0x401E0F00` = `mov r3,#9`; `strh r3,[msg]`, queue 0 (`0x401E0F70`); queue-0 type table `0x401E0C40[9]=0x401E0DB0` → `0x401DF9CC` → `halusbBulkDataRx(dst=[p+0], len=[p+8])` | **VXB** (T-070, re-asserted here) |
| C5 | Bulk RX destination direction | PIO: `ldrb r1,[0x10005000+0x208]` / `strb r1,[r6,r2]` (dst=arg0); DMA: `str r0,[r4,#0x394]` = translated buffer, `str r1,[r4,#0x398]` = len−1, `strb #0x10,[r4,#0x390]` | **VXB** |
| C6 | Prepare request `bRequest 0x70` | dispatch `cmp r6,#0x70; beq 0x401E1548` (`0x401E13C4/13C8`, reached from the **bit7==1 / IN** branch); handler: `size = wValue | wIndex<<16` (`0x401E1558`), `malloc(size)` (log `"size:%d"`, `"pbuf = %x"`), zero-fill, `malloc(0x10000)` → `[+0x20]` (log `"pispImemBuf=%x"`), and fills the reply buffer `[0] = 2`, `[1..4] = pbuf` LE | **VXB** (device behaviour); the IN-direction transfer plumbing of the op=1 stage is not fully traced; that the host uses the returned address is **VHA/SC** |
| C7 | Loader handoff | state 6 `0x401E1F40`: `[+0x3c]==0 → 0x40000000`; device getter `0x40021C7C(1)`, method `[+0x60]` with `(0xA, base+0x800, -1)`; `memcpy(0x3F000000, base+0x800, 0x4000)`; `0x401EB1EC(source=+0x28, base=+0x20, len=+0x2c, dst=+0x3c)` → stub `0x401ED070` → copy → `blx` | **VXB** (T-045/T-068 lineage, re-asserted) |
| A1 | Authorization | **none**: no magic, checksum, signature, nonce, capability, mode word, serial or challenge anywhere in `0x401E19C4–0x401E1DA4`, in `0x401DF9CC`, or in `0x40056798` | **VXB (bounded negative)** |
| A2 | `[0x40FD0D4C]` gate | single-byte USBCONTROL busy flag: message type 0 sets it to 1 (`0x401E0BC0`) then calls stop `0x401E0B64`; type 1 clears it (`0x401E0C1C`) after start-side calls; `cmp gate,#1 / beq skip` @`0x401E0C28/C2C` blocks type dispatch while set | **VXB**; **not** a host-authorization gate (no host message writes it) |
| A3 | State byte lifecycle | initialised to 2 by the slot-0 abort/init function `0x401E122C` (`0x401E123C/1244`); 11 stores: 9× `#2`, 1× `#3`, 1× `#6`; **no reset after 6** | **VXB** (T-082 §3; T-081 §5) |
| A4 | Asynchrony | the `op=3` submission uses timeout 0 and returns after queueing; state is set to 6 immediately after the post; the receive runs in the `USBCONTROL` task | **VXB** (T-070 §6) |
| H1 | Host request/index/length placement | T-067: request `0xFD`, index `0x04F7`, length `0x0C`, payload via `WriteFile`; driver-struct offsets INCONCLUSIVE | **VHA (values) / UNK (placement)** |

### 2.1 Placement and length constraints (Q4)

| Constraint | Instruction | Consequence |
|---|---|---|
| chunk unit | `ldrh r4,[0x40E4E818+4]` @`0x400567A8`; if `[0x40D64E64+2]≠0` chunk := `0x100000` (`0x400567B4/BC`) | runtime value; unit 0 would fault at `udiv` |
| packet count | `udiv r4, (unit−1+len), unit` @`0x400567F8`; stored `0x10005000+0x440` | no total-length cap is applied |
| PIO vs DMA | DMA only if `[0x40D64E64+3]≠0` **and** `chunk > 0x3f` (`0x4005686C–7C`) | PIO path has no alignment requirement |
| destination alignment | `tst r6,#0x1f` / `beq 0x400568D8` @`0x400568B8/BC` (fall-through = assert) | DMA path **requires 32-byte alignment**; failure logs `hal_usb/hal_usb.c` and calls `0x40007148` (log + `bkpt`) |
| descriptor base | `bic fp,r6,#0x3f` @`0x400568D8` | transfers use the enclosing 64-byte block |
| range validation | `0x4002A7BC`: `cmn r0,#0xC0000001; bhi` → start must be `≥ 0x40000000`; `tst r4,#0x3f; bne` → start 64-byte aligned; start and end−1 must be `< (limit+0x400)<<20`, `limit = 0x40002B0C()`; returns `bic r0,r4,#0x40000000` | out-of-range/unaligned destinations divert to a log + `0x40007148` assert (`bkpt`); per T-052 §item 37 the assert path falls through to the same translation **if `BKPT` returns**, so this is a hazard/divergence, not a demonstrated rejection |
| length | `+0x2c` may be up to 2³²−1 and `lsl #8` wraps for `payload[12] ≥ 0x1000000` | no device-side plausibility check |

**Consequence for reachability:** the *intended* destination is a device-allocated buffer whose
address the device returns to the host in the `0x70` reply. The device does **not** re-check
`payload[0]` or `payload[8]` against that allocation, so any address in the validated range is
accepted — but an out-of-range address hits the assert path rather than a graceful error.

## 3. Mode-4 entry paths, with persistent side effects (Q1, Q6)

Persistent-write census method: direct `BL` to the anchors `0x40010330` (vfs write),
`0x400CDE5C` (libnand write), `0x40518C84` / `0x40125E4C` (COLDDATA read-modify-write; the
latter is the validated save entry of Finding #39), `0x40035DDC` (raw device op), scanned over
each enclosing function `[entry, next prologue)`. Scope: **direct calls only**; thunks, indirect
calls and unexpanded callees are blind spots.

In row 1 the dispatched value is the command's numeric argument: `0x40522BA8(argc, argv, args)`
does `mov r5,r2` (`0x40522BBC`) and the personality switch reads `ldr r3,[r5,#8]`
(`0x405234D4`), the same argument slot the sibling sub-commands (`afctrl`, `barcodeset`, …) use.

| # | Site | Enclosing function | Entry context (evidence) | Trigger class | Persistent write in body |
|---|---|---|---|---|---|
| 1 | `0x40523654` | `0x40522BA8` (`clbt` debug command; table record `0x40E18094/98` `"clbt"`/`"ClbtCommand"`) | personality dispatcher inline: `ldr r3,[r5,#8]` (command argument), 6-way table, arm 4 logs APITEST | **debug console** (`clbt usb <n>`) | **YES** — 6 direct `BL 0x40125E4C` sites in the same function (e.g. `0x40522E84`) |
| 2 | `0x4031D50C` | `0x4031D498` (`"usbt"`, debug table `0x40DFC1B0`) | USB stop → display/status calls → mode 4 → USB start (`0x401DFE4C/88`) | **debug console** | no (calls `0x4038D764`, `0x40004064`, `0x401836EC`, `0x4018381C`, `0x4006A074`, `0x400DFE8C`, `0x40003DD4`×5) |
| 3 | `0x4031D57C` (tail) | `0x4031D548` (`"usbms"`, debug table `0x40DFC180`) | argument-passing `mov r0,r4; b 0x4038D6D0`; any mode 1..7, incl. 4 (and the mode-7 `sp+7` garbage edge) | **debug console** | no |
| 4 | `0x405181D8` | `0x40517B1C` (`UIMode_CameraStart`; strings `ChkMount`, `StartMain`, `DialMode`) | conditional: byte0 bit0 of `*(*(0x40D6D014))` set **and** `byte[0x40E65950+0x101D]==0` → reload `USBSTR.TXT`, mode 4, USB start | **UI (camera start with a cable/charger-status bit)** — bit identity **UNK** | no |
| 5 | `0x405C88F0` | `0x405C88C4` (entry of UI mode `0x7000`; adjacent handler string `UIMode_UsbMassCreate`) | if `[0x40E65950+0x101B]≠0` stop USB and clear it; mode 4; `[0x40E65950+0x101C]=4`; `[0x40E06590+0x40]=0` | **UI mode start** (`0x404D5C78` under mode word `&0xF000 == 0x7000`) | no |
| 6 | `0x404D4FEC` | `0x404D4FA0` | event `0xF0000044` → reload `USBSTR.TXT`, mode 4, USB start; other arms log `"Start wait LinuxBooting…"`, `"ClbtMode == Linux ready!!"` | **ClbtMode/test event** | no |
| 7 | `0x404D6200` | `0x404D5D84` | UI-mode state machine (card/system messages) | **UI mode handler** | no |
| 8 | `0x404D68B4` | `0x404D665C` (callers `0x404DB3C0`, `0x404DD5B4`; string `"External Memory"`) | UI-mode state machine | **UI mode handler** | no |
| 9 | `0x404D7550` | `0x404D7058` | UI-mode state machine | **UI mode handler** | no |
| 10 | `0x404D8804` | `0x404D7E7C` (caller `0x404DB3A0`; near `"USB Out and Power off !!!"`) | UI-mode state machine | **UI mode handler** | no |
| 11 | `0x404D9C7C` | `0x404D9740` (caller `0x405CABF0`) | UI-mode state machine | **UI mode handler** | no |
| 12 | `0x404DAAB4` | `0x404DA790` (tail entry from `0x404DB3D0`) | UI-mode state machine | **UI mode handler** | no |
| 13 | `0x405DD6CC` | `0x405DD4F0` | calibration entry: display gate, **mode 4 before** `BL 0x405DAA2C` calibration-data init | **calibration entry** | **YES** — unconditional COLDDATA.BIN save in the initializer (Finding #39, validated T-062) |
| 14 | `0x406737A4` | `0x40673548` (`Deb_System` command handler, `"==== Deb_System: %d ===="`) | case: UI mode word ← 0, USB stop, load `USBTEST.TXT` (resource 0x50), mode 4, USB start | **debug console sub-command** | not on this case; a sibling case writes COLDDATA (`0x40673CF8`, `"set CalibData.ColdFlag.FgUsbMode…"`) |

**Answer to the decision-critical distinction:** the loader personality does **not** require the
calibration entry. At least three non-calibration mode-4 selectors perform no persistent write in
their own bodies (paths 2, 3, 5; plus UI branches 6–12 and the cable-conditional branch in path
4). The unconditional COLDDATA save is specific to path 13, and the `clbt`/`Deb_System` consoles
write COLDDATA for *other* sub-commands.

**Also established:** the ordinary USB **connect** message (USBCONTROL type 3, `0x401E0D18`)
does *not* select a personality. It calls the descriptor parser `0x4018B988` directly with
`r0 = "A:\RO_RES\USBSTR.TXT"` (`0x401E0D5C/1D64`) (keys `USB_VENDOR_ID`, `USB_{PCCAM,VNDR,MSDC,SIDC,HIDUVC}_PRODUCT_ID`,
`USB_MANUFACTURER_NAME`, `USB_PRODUCT_NAME`, `USB_SERIAL_NUMBER`, `MSDC_*`, `SIDC_*`,
`UVC_H264_FR_SIZE`, `USER_DEF_STRING_EXT*`) and programs descriptor shadows (`0x401B9480`
writes a u16 ID into `0x40D77E14`-relative registers). No `sp5kUsbModeSet` call exists in that
parser or in the type-3 handler (scoped BL census). **So the personality is chosen before the
host connects** — by the UI mode in force, by the calibration/debug entries, or by a persistent
calibration flag (`CalibData.ColdFlag.FgUsbMode`) — not by the host's enumeration.

**Alternative interpretation considered and not excluded:** UI handlers 6–12 might be reached only
in the calibration ("ClbtMode") UI tree rather than in normal shooting/playback. The strings in
the `0x404D4xxx`/`0x404D5xxx` cluster (`"ClbtMode == Linux ready!!"`,
`"Start wait LinuxBooting…"`, `"SystemCardError CARD IN uwLastMode"`, `"External Memory"`) sit
with calibration/test-mode code, so paths 6–12 are **PROV** as to user reachability. Paths 4 and
5 are *not* in that cluster (path 4 is `UIMode_CameraStart`, path 5 the `0x7000` UI-mode entry),
which is why they carry the reachability weight.

## 4. Authorization, checks and gates (Q5)

* **No authentication material.** `0x4F1..0x4F7` contains no magic word, version word, checksum,
  signature, certificate, nonce, session id or host identity test. The only "format" test is the
  index range and `bRequest == 0xFD`.
* **`0x4F3` is the only family member with a parse gate.** It bulk-receives `len` bytes
  (`0x401E1C10`), calls `0x4000DBEC` (an 8-record DRAM-parameter walk returning a nonzero
  aggregate); on success it zero-fills `0x3E00` bytes at `0x3F000200` and copies `len` bytes
  there (`0x401E1C44–68`).
  `0x4F1`/`0x4F7` do not call it. Grade: **VXB** that the gate exists and gates only `0x4F3`;
  the gate's *semantics* are **UNK** (not a signature claim).
* **`[0x40FD0D4C]`** is an internal USBCONTROL busy byte (set by message type 0 "stop", cleared
  by type 1 "start"); while 1 the handler skips all type dispatch. No host-reachable message
  writes it. It is a sequencing artefact of start/stop, **not** an authorization gate.
* **Runtime state required:** personality 4 (idx 0), state byte 2 at arming, and (for `0x4F7`)
  `[+0x20]` non-NULL, which the `bRequest 0x70` prepare handler allocates. `0x4F7` also needs a
  type-10 completion event to run the boot body (queue-1 dispatch), so the sequence is
  `0x70 → 0xFD/0x4F7 → bulk data → completion → handoff`.
* **No sequence counter / replay protection** in the inspected windows; the state machine is
  single-byte and is not reset after state 6 (a second type-10 event would re-run the handoff
  with the stored operands — T-081 §5 corollary, **VXB**).

## 5. The first missing link

The device-side chain from `payload[0]/payload[4]/payload[8]` through `0x401E0EA0(op=3)` → type 9
posted to the `USBCONTROL` queue → `halusbBulkDataRx` → `*pispBuf` is instruction-validated.
What is **not** established is the **attribution of the bulk transfer**: no in-slice evidence
connects the bytes the host writes after the command to the FIFO/DMA channel that `0x40056798`
drains. `halusbBulkDataRx` takes no endpoint parameter, programs no endpoint number (only a
direction/command byte and a data window), and T-067 left the host's endpoint choice
INCONCLUSIVE. In one sentence:

> **First missing link = the bulk-OUT endpoint binding:** `payload[0]` is provably the *address*
> the USB receive writes, but the *bytes* are only attributable to "the controller's bulk data
> window", not to the endpoint the host writes.

Ordered second and third gaps (distinct, not substitutes): (i) the control-OUT 12-byte payload's
arrival is validated only from the EP0 FIFO side — host transport placement remains
INCONCLUSIVE (T-067); (ii) nothing orders the asynchronous bulk receive before the state-6
handoff (`op=3` post has timeout 0 and state is set to 6 immediately afterwards).

## 6. Negative controls and harness

`python3 scripts/disassembly/t092_verify.py` → **204 checks, 0 failures, exit 0**. Controls that
can fail and do discriminate: op=3's type word `9` vs op=1's `6` and op=2/4's `11/13`; queue-0
table entry 9 vs entries 6/11/13; queue-1 table entries 7/10/12 equal, 0 and 1 different;
`0x4F8` maps outside the `cmp #6` range; mode 3→2 vs mode 4→0; the early-store guard skips only
`{0x4F4,0x4F5}`; `0x401E1B44` is a load at `+0x28` (not a `mov`, not `+0x2c`); the `lsl` field is
8 (not 7/9); `0x4002A7BC`'s `cmn` operand is `0xC0000001`; the rotated-immediate decoder was
checked against `mov r0,#0x80000`; the literal-pool resolver against the state slot.

My own tool defects caught by these self-tests (this task's error class): (a) `mov`-immediate
opcode field tested at bits 27:26 instead of 27:25 → the mode-4 census initially returned 0/13;
(b) rotated-immediate value used `imm12` instead of `imm8` → `mov r0,#0x80000` decoded as
`0x1C080000`; (c) literal-LDR test used bits 31:24 instead of 27:20. All three were fixed and
the harness re-run before any claim above was written.

## 7. Function index (this task's slice)

| Address | Tentative role | Key evidence | Confidence | Xrefs |
|---|---|---|---|---|
| `0x401E1280` | vendor request dispatcher / loader state machine (slot 0) | state byte + 7-entry table; state-2/3/6 bodies | high | 1 (registration) |
| `0x401E12C0–0x401E19C4` | state-2 parser (setup fields, arming) | header stores, `bge`, `cmp r8,#0` | high | via table |
| `0x401E19C4–0x401E1F18` | state-3 vendor executor (`0xFD` family) | `cmp #0xFD`, index table, per-command bodies | high | via table |
| `0x401E1F40` | state-6 loader handoff | field loads, device read, memcpy, `blx 0x401EB1EC` | high | table entry only |
| `0x401E0EA0` | message shim `(op,buf,len)` | op→type table, `strh`, queue post | high | ≥2 |
| `0x401DF9CC` | type-9 consumer → `halusbBulkDataRx` | field loads, call, type-10 post | high | 1 |
| `0x40056798` | `halusbBulkDataRx(dst,len)` | direction strings, PIO/DMA, `0x4002A7BC` | high | 1 |
| `0x40056048` | EP0 FIFO → buffer drain | count `+0x410`, bytes `+0x200` | high (role medium) | 1 |
| `0x401DF6D0` | EP0 data-stage state machine | loop to completion, type-6 re-arm | medium | callback table |
| `0x401BA030`/`0x401BA0AC` | queue-1 dispatcher and idx→handler stub | table, `ldrb idx`, `ldr [+0x2c]` | high | 1 |
| `0x4038D6D0` | `sp5kUsbModeSet(mode)` | map copy, bounds, setter call | high | 31 |
| `0x40522BA8` | `clbt` debug command handler (contains personality dispatcher) | argv compares, `[r5+8]` table, COLDDATA writes | medium-high | table entry |
| `0x4031D498` / `0x4031D548` | `usbt` / `usbms` debug commands | debug table records, mode 4 / pass-through | medium-high | table entries |
| `0x40517B1C` | `UIMode_CameraStart` | strings, conditional mode-4 block | medium | 1 (`0x404D5C54`) |
| `0x405C88C4` | UI mode `0x7000` entry (USB mass create family) | mode 4, mode-word set | medium | 1 (`0x404D5C78`) |
| `0x4018B988` | `USBSTR.TXT` descriptor-config parser | key strings, `0x401B9480` shadows | medium-high | via `0x4015CA94` |
| `0x40673548` | `Deb_System` command handler | selector table, `USBTEST.TXT`, COLDDATA case | medium | none found |

## 8. Remaining unknowns, ordered by consequence

1. **Bulk endpoint binding** (§5) — the only device-side static gap; needs the personality-4
   endpoint configuration (USB core init `0x401DFE4C/0x401DFE88`, callback registration at
   `0x401E06CC`, descriptor blobs `USBUVC15.BIN`/`USBHIDE.TXT`).
2. **User reachability of mode 4** — who writes the UI mode word `0x40E65950+0x1008 = 0x7000`,
   and what sets `[0x40D6D014]` bit0 (path 4). Both are runtime/event questions; the string
   `UIMode_SetupBootFwUpdate` (`0x40BAC0E0`) exists but has no literal reference I could resolve.
3. **Ordering** of the async bulk receive vs. state 6, and the second-boot re-entry hazard.
4. **`0x4F3`'s parse gate** (`0x4000DBEC`) semantics — irrelevant to `0x4F1/0x4F7`.
5. **`0x70` reply plumbing** — the device writes the 5 reply bytes into `[+0]`; the IN-direction
   handling of the op=1 descriptor is not fully traced (the traced state-2/3 paths are OUT-side).

## 9. Handoff

* **Result:** the loader's *protocol prerequisites* are now a byte-level model with no
  authentication component; the personality that exposes it is selectable by ordinary UI paths,
  not only by calibration. The end-to-end "host bytes → execution" claim is **still UNKNOWN**,
  and the first missing link is the bulk endpoint binding (§5), not the device code.
* **Artifacts:** this report; `scripts/disassembly/t092_{lib,probe,xref,modes,modes2,verify}.py`
  (`t092_verify.py` = 204 checks, exit 0).
* **Reproduce:**
  ```
  shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  python3 scripts/disassembly/t092_verify.py     # 204 checks, 0 failures
  python3 scripts/disassembly/t092_modes.py      # mode-4 site -> enclosing function -> calls
  python3 scripts/disassembly/t092_modes2.py     # + strings + direct callers
  python3 scripts/disassembly/t092_xref.py 0x40D79B21 0x40FD0D4C 0x40FD0D50
  ```
* **For the validator:** re-derive from raw words (i) the state-2 header stores and the
  `ldrsb/bge` + `cmp r8,#0/bne` arming pair; (ii) `0x401E1B8C` shift field and `0x401E1D74`
  `+0x3c` store; (iii) the `0x70` handler's `orr r5,sl,r5,lsl #16` and `str r0,[r7,#0x20]`;
  (iv) `0x40056048`'s `+0x410`/`+0x200` windows; (v) the mode map and the arm-4 string; (vi) the
  debug-command table records for `usbt`/`usbms`/`clbt`; (vii) that no `BL 0x4038D6D0` exists in
  the type-3/USBSTR parser path.
* **Single best next experiment (offline):** resolve the personality-4 endpoint configuration
  from `0x401E06CC` registration + `0x401DFE4C/0x401DFE88` + the `USBUVC15.BIN`/`USBHIDE.TXT`
  descriptor blobs, and state which endpoint numbers exist and which one `0x40056798` drains.
  That is the last static link in "host bytes → `pispBuf`"; ordering and reachability then need
  device or event evidence and separate owner approval.
