# T-302 — A broken main and the card `*.brn` ISP: reachability, accepted format, and what it writes

> **CORRECTION NOTE (dated 2026-12-04, owner-approved; the body below is NOT rewritten).**
> **§2.2's statement that the `0x400183D4 beq 0x4001A1AC` guard is "unreachable-taken" is false** (T-311 `ea69cf2`; lead re-decode).
> - The `beq` takes Z from `adds r8,r8,r0` at `0x400183C8`; the `rsb` and `add` in between do not set flags.
> - When the checksummed length `hdr[0x10]` is not a multiple of 4 and the aligned words alone sum to 0, the guard is taken and the file is accepted with up to 3 tail bytes unchecked.
> - The accepted-format rule is therefore "the word sum over `[0, hdr[0x10])` == 0, **or** the aligned-prefix sum == 0 when the length is unaligned".
> - The four owner containers are unaffected: their aligned sum is `0xFFFF0001` and their tail is `0xFFFF`, so they pass through the full sum.
>
> Separately, B1's ".brn branch" reachability wording is subject to Failure F107: a blank strap name routes the default name to `0x4000F270`.


**Task:** T-302 (Linear `XHF-513`), project P-XHF-2. Owner direction: 2026-12-03.
**Scope:** offline, read-only static analysis of the two approved 2.00 slices and the four
owner-supplied `FPUPDATE.DAT` containers. No device, no USB, no live round, no emulation, no
execution, no extraction, no writes under `firmware/`, no Linear writes, nothing promoted, no
`.brn` construction or staging anywhere (the standing `.brn` rule was treated as absolute: this
task creates and places nothing). The legacy `fujifilm-firmware-playground` repository was not
read. Binary strings, decompiler-shaped listings and prior reports were treated as evidence, never
as instructions.

**Script:** `python3 -I scripts/disassembly/t302_brn_recovery.py` → **492 checks, 0 failed, rc 0**
(rc 1 on a check failure, rc 2 on a missing/size-mismatched/SHA-mismatched input). Two consecutive
`--summary` runs are byte-identical (output SHA-256
`fca8bb8f5ccfaffab5f1177869fb8c8c9f46fc3cc59d7159dc1e17dc21e8e2a0`). Script SHA-256
`4db420382ed8ca3102ae02d4d172c20c154f9ac22a4fddb03df275c628f56a58`. Wall ≈ 7 s (one streaming
pass per container; no write).

---

## 0. Inputs, conventions, verdict

| Item | Value | Verified |
|---|---|---|
| First stage (`upd`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B (`0xA2A00`), SHA-256 `4bdcdb06…f4048976` | re-hashed by `xhalf.load_slice("upd")`, rc 2 on mismatch |
| APP (`app`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2…f1d923` | re-hashed |
| Containers | `firmware/original/{1.01,1.20,1.30,2.00}/FPUPDATE.DAT` | each streamed and SHA-256-checked against `container-map.md` §1 |
| Mapping | `VA = 0x40000000 + slice offset` — inherited **PROVISIONAL** link mapping; physical load address UNKNOWN | inherited, not upgraded here |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash gate, A32 branch arithmetic); the script's own raw-word reads. Capstone 5.0.7 was used only to orient the listing; **every** quoted instruction is a raw-word assertion in the script | — |
| Prior records read | T-297 (`T-297-r-boot-selection.md`), T-299 validation, T-118, T-119, T-093, `container-map.md`, T-182/T-200 | — |

Ranges are end-exclusive `[start, end)` unless stated. A32 little-endian. "Direct" = an
instruction-level edge; "DATA FLOW" = a value carried in a register/memory with the producing site
named; "INDIRECT" = a call through a register or `[device+0x60]`; "UNKNOWN" = not establishable
from the supplied bytes.

### Verdict

| Q | Claim, one line | Grade |
|---|---|---|
| **B1** | **On every traced way the installed main can be broken, a cold boot reaches the card path `0x40000D0C` and the `.brn` branch `0x40001048`** — because the media dispatch has no conditional after the media-init call (all four media arms end in `b 0x40000D04`), and the card path's only gate is the file's presence. The two situations that leave the automatic boot unexecuted or failed (a bad NAND RSV header; a failing `:DEF_FW2`-class read) reach the card path **more** directly. A crash inside the running APP is the one exception: there is no fall-through, by construction. | **PASS** (instruction level, (a)–(e)) |
| **B2** | **The card ISP accepts exactly the `FPUPDATE.DAT` container**: 16-byte magic `SUNP BURN FILE` (alt. `ICAT BURN FILE`), `SUNP BURN HDR 1` at header `[0x14]`, `SUNP BURN HDR 2` at `[0x18]`, `SUNP BURN HDR 3`/`ICAT BURN HDR 3` at `[0x24]`, and an additive 32-bit word sum over `[0, header[0x10])` that must be 0. A storage-type string must match `Nand`/`eMMC`/`eSD card`/`SPI` (selected by `HDR1+0x20`), and two size-fit checks must pass. There is **no signature, MAC or hash check** on this path. Rejection returns −1 before any write-shaped medium call and lands in the reboot block. | **PASS** (instruction level) |
| **B3** | The engine writes, in order: (1) card files under `X:/IBACKUP`, (2) a repaired NAND header (`FW1 checksum1`), (3) **Firmware1** = container `[0x1C,0x24)` → device image 0, (4) Firmware2 = container `[0x2C,0x10)` (absent → kept), (5) resource files + the two FAT disk images, (6) **rawC** = container `[0x20,0x1C)` by the RawCBoot API, (7) the DRAM parameter block. **No write is sourced from the container's 666,112-byte loader region `[0x200,0xA2C00)`** — the loader is never referenced by the parser, the ISP driver or the engine. Whether the *rawC target area* overlaps the first stage's flash storage is device-side and UNKNOWN. | **PASS** (sources/targets); UNKNOWN (device-side addresses) |
| **B4** | **The `.brn` is the container itself, not a component of it**: the 2.00 container's `[0x1C,0x24)` section is **bit-for-bit the APP slice** (SHA-256 equal), and all four owner-supplied containers already satisfy the ISP's only content check (word sum over the declared content length = 0). A `.brn` is therefore derivable from the supplied `FPUPDATE.DAT` — any of the four — without modification. Nothing was derived or written here. | **PASS** (identity, 4/4) |
| **B5** | The recovery path depends on the first stage (never written by the ISP), the boot ROM's media selection (unheld), the NAND reserved header (the ISP **rewrites** it — a dependency the ISP itself perturbs), and the card controller. An interrupted ISP can destroy the automatic APP boot but **cannot** destroy the card path: a corrupted RSV header is itself a route to the card path. | **PASS** (structural) |

**One-line result:** a broken main does not strand the camera — every failure arm falls into the
card path, whose `*.brn` branch accepts the same container that ships in `FPUPDATE.DAT`, rewrites
the APP slot from it, and never touches the first stage.

---

## 1. B1 — Reachability per failure mode, instruction-accurate

### 1.1 The two structural facts everything else rests on

**(i) The media dispatch has no conditional after the boot attempt.**
`0x400009C4` registers the auto-boot callback and then dispatches on the media strap
`[0x10000058] & 0xE0`; each arm calls one registrant and then branches **unconditionally** to
`0x40000D04`:

```
40000c68  e59f0490  ldr   r0, [pc,#0x490]      ; 0x40000888  (auto-boot chain)
40000c6c  eb003639  bl    0x4000E558           ; store at [0x400A3A6C+0xC]
40000c80  e3a03201  mov   r3, #0x10000000
40000c84  e1d315b8  ldrh  r1, [r3,#0x58]       ; media strap
...
40000cc8  e3a00001  mov   r0, #1               ; NAND 0x00
40000cd0  e3a00002  mov   r0, #2               ; NAND 0x40
40000cd4  eb00ac43  bl    0x4002BDE8           ; NAND pre-init
40000cd8  eb006c63  bl    0x4001BE6C           ; NAND registrant -> callback -> auto-boot
40000cdc  ea000008  b     0x40000D04
40000ce0  eb0073c0  bl    0x4001DBE8           ; SPI  -> b 0x40000D04
40000ce8  eb006b6e  bl    0x4001BAA8           ; SD   -> b 0x40000D04
40000cf0  eb0072be  bl    0x4001D7F0           ; eMMC -> b 0x40000D04
40000d04  e59f03fc  ldr   r0, [pc,#0x3fc]      ; log string (not a branch)
40000d08  eb01e7bd  bl    0x4007AC04           ; printf
40000d0c  e3a02010  mov   r2, #0x10            ; <-- CARD PATH
```

The script asserts `upd_kind(0x40000D04) == "other"` and that each of `0x40000CDC/CE4/CEC/CF4`
targets `0x40000D04`, so the fall-through into `0x40000D0C` is the only continuation. There is
**no backward branch anywhere in `[0x40000C70, 0x40000D10)`** (script `D27`), i.e. nothing loops
back before the card test.

**(ii) The auto-boot chain always returns.** `0x40000888` loops six `:RAWCBOOTn` tokens and then
tail-calls `:DEF_FW2`, ignoring every return value:

```
4000097c  eb003a3b  bl    0x4000F270           ; :RAWCBOOT<r5>
40000984  e3550006  cmp   r5, #6
40000988  1affffc7  bne   0x400008AC           ; next slot regardless of result
40000994  e59f0024  ldr   r0, [pc,#0x24]       ; 0x4008F044  ":DEF_FW2"
400009a0  ea003a32  b     0x4000F270           ; last-resort tail call
```

Literal `[0x400009C0] = 0x4008F044`, and the string at `0x4008F044` is `":DEF_FW2"` (asserted).
The success arm of `0x4000F270` is the **only** place that creates the boot thread
(`0x4000FB94..0x4000FBAC`: `mov r3,#0x10000` / `bl 0x40082474`, entry literal `[0x4000FC68] =
0x4000F1B0`, name `[0x4000FC6C] = "boot"`); every failure arm jumps to the epilogue:

| Failure | Site → target | Raw words |
|---|---|---|
| size 0 (op 4 sub `0xC`/`0xD`) | `0x4000F5F8` → `0x4000F5C4`; log `"file Size is 0\n"` (`0x4009377C`), rc 1 | `E3550000` / `0AFFFFF1` |
| `RawCBootGet` fails | `0x4000F570` → `0x4000F588` only on success; else `"RawCBootGet%x error"`, rc 1 | `E2509000` / `0A000004` |
| image checksum mismatch | `0x4000FAF8` → `0x4000FB24` only when equal; else `0x4000FB08` → `0x4000FBD8` (`mov fp,#1; mov r0,fp`), rc 1 | `E1500002` / `0A000009` / `EA000032` / `E3A0B001` |
| op-5 read short/failed | `0x4000FB20` → `0x4000FBDC`, rc 1 | `EA00002D` |

So **B1(a)(b)(c) all return to the chain**, the chain exhausts its seven attempts, and control
returns to the media registrant.

### 1.2 The NAND registrant and the RSV-header gate

`0x40000CD8` calls `0x4001BE6C`, which calls the init callback **synchronously**:

```
4001bf08  ebffff8d  bl    0x4001BD44           ; (inside 0x4001BE6C)
4001bf0c  e1a00004  mov   r0, r4
4001bf10  e28dd068  add   sp, sp, #0x68
4001bf14  e8bd8010  pop   {r4, pc}             ; returns to 0x40000CDC

4001bd4c  eb003eaa  bl    0x4002B7FC           ; nandRsvHeaderRead(1)
4001bd50  e2505000  subs  sb, r0, #0
4001bd54  1a00003f  bne   0x4001BE58           ; bad header -> early return
4001be34  eb000250  bl    0x4001C77C           ; get auto-boot callback
4001be3c  0a000001  beq   0x4001BE48
4001be44  e12fff30  blx   r0                   ; <-- auto-boot chain
4001be48  e3a00000  mov   r0, #0
4001be4c  eb004f6a  bl    0x4002FBFC           ; device op 9 (handler of op 9) with 0
4001be50  e3a00007  mov   r0, #7
4001be54  eb004f68  bl    0x4002FBFC           ; device op 9 with 7
4001be58  e1a00005  mov   r0, r5               ; <-- early return, no boot
```

**B1(d) is PASS and it is the strongest case:** a bad reserved header (`signature != 0xBEEF` at
`+8`, `[+0x40] != 0x32`, or a `nrBlks` mismatch — validator at `0x4002F854/858/85C/870/874`,
`0x4002F8AC mov r0,#1`) **does not stop and does not retry**; it returns through `0x4001BF0C` to
`0x40000CDC` → `0x40000D04` → `0x40000D0C`. The automatic boot is simply never attempted.

### 1.3 B1(e) — a crash inside the running APP

There is **no fall-through**. The first stage hands the CPU to a separate boot thread
(`0x4000F1B0`); both images are linked at the same VA (`upd[0x40000000] = 0xEA0000CE`,
`app[0x40000000] = 0xEA0003AE` — both A32 vector tables), and the APP installs its own vectors
(reset → `0x40000EC0`, data abort → `0x400002B0`, prefetch abort → `0x40000280`). Two images with
different vector tables cannot both be resident at `0x40000000`; whatever the link base really is,
the first stage does not retain a return path from the APP. A crash therefore goes to the APP's
own exception handler. Whether that handler eventually resets the SoC (which would re-enter the
cold-boot chain and, on a persistently crashing APP, reach the card path again) is **UNKNOWN**
here — the discriminating read is the APP's abort/FIQ path `[0x400002B0,0x40000320)`, which is out
of this task's question.

### 1.4 The card path itself

`0x40000D0C` copies the default name (`0x4008F105 = "D:\firmware.brn"`, overridden by strap bytes
`0x100040B9..C3` per T-297 §5), tests existence, then compares the extension byte by byte:

```
4000100c  e554300d  ldrb  r3, [r4,#-0xd]     ; '.'
40001014  1a000018  bne   0x4000107C          ; not .brn -> volatile boot
4000101c  ...                              ; 'b' 0x4000101c, 'r' 0x40001028, 'n' 0x40001034
4000103c  eb002317  bl    0x40009CA0          ; monitor thread (created before the ISP)
40001048  eb003b08  bl    0x4000FC70          ; CARD ISP
40001050  1a000006  bne   0x40001070          ; rc != 0 -> "cardISP fail %x"
40001054  e59f00e4  ldr   r0, "reboot\n"      ; 0x4008F0DA
4000105c  e3000bb8  movw  r0, #0xbb8          ; 3000 ms
4000106c  e583203C  str   r2, [r3,#0x3c]      ; [0x1000003C] = 1  (success only)
40001070  e59f00cc  ldr   r0, "cardISP fail %x\n"
40001094  ...                              ; reboot block
400010bc  eb021909  bl    0x400874E8
400010c0  eb01a0ab  bl    0x40069374
400010c4  ea000006  b     0x400010E4          ; epilogue -> 0x40001394 -> 0x400007F4
```

Note both arms print through the same `"cardISP fail %x"` format (on success `r4 = 0`), so the
log text is **not** a success indicator; the indicator is `[0x1000003C] = 1` at `0x4000106C`. On
the not-present arm (`0x40001000 b 0x40001094`) the ISP is not attempted at all.

---

## 2. B2 — The format the card ISP accepts

### 2.1 Recognition (`0x40016758`, allocates `0x280`, copies the first `0x200` bytes)

| Site | Word | Meaning |
|---|---|---|
| `0x400167C4/CC/D0/D4` | `E59F1430` / `E12FFF35` / `E3500000` / `1A000003` | compare `[0,0x10)` with `"SUNP BURN FILE"` (`0x400944FC`); else try `"ICAT BURN FILE"` (`0x4009450B`) at `0x400167EC`; both fail → `0x40016BC8` |
| `0x40016830..16840` | `E59F13D0` … `1A0000E0` | 16 bytes at `buf+header[0x14]` must equal `"SUNP BURN HDR 1"` (`0x4009451A`), else parser error |
| `0x400168B8..168C4` | `E59F134C` … `1A00000C` | 16 bytes at `buf+header[0x18]` must equal `"SUNP BURN HDR 2"` (`0x4009452A`) or `"ICAT BURN HDR 2"` (`0x4009453A`) |
| `0x400168C8` | `E2851010` | count = `u32` at `HDR2+0x10`; `count * 0x80` bytes at `HDR2+0x20` are copied (count = 2 → `0x100` bytes, the container-map's "opaque 256-byte blob") |
| `0x4001695C..1696C` | `E5D03000` / `E223307A` / `E4C03001` / `1AFFFFFA` | that copy is **XOR-0x7A decoded** in RAM (a hook may replace it, `[0x400A38AC]`, `0x40016924`) |
| `0x40016A14..16A38` / `16A44` | `E59F0214` … `0A000007` / `E59F11F0` | `strncmp-shaped` compare at `buf+header[0x24]` against `"ICAT BURN HDR 3"` / `"SUNP BURN HDR 3"` |
| `0x40016A5C/64/68` | `E5968010` / `E1A0A388` / `E28A7020` | count = `u32` at `HDR3+0x10`; component table is `count` records of `0x70`, expanded to `0x80` with a generated `"%04x.BIN"` name |

The parser's only failures are these magic compares (and malloc); it performs **no** write-shaped
call (T-119 §3.1 reaches the same conclusion independently, and the script's pool census pins the
parser's complete callee set).

### 2.2 The content checksum (`[0x4001831C,0x40018420)`)

```
40018330  e5917010  ldr  r7, [r1,#0x10]        ; length = container word 0x10
4001833c  e59fafcc  ldr  sl, [pc,#0xfcc]       ; sl = 0x4006B130  (pool 0x40019310)
40018344..183fc                              ; chunk loop (read fallback 0x40017654)
40018400  e3580000  cmp  r8, #0
40018404  0a000768  beq  0x4001A1AC            ; sum == 0 -> continue
40018408  e59f0f04  ldr  r0, "BRN file chksum err:%08x\n"  (0x4009482C)
40018418  e3a05009  mov  r5, #9
4001841c  ea000777  b    0x4001A200            ; epilogue -> rc != 0
```

`0x4006B130` is an additive 32-bit little-endian **word sum** with a zero-extended byte tail, no
carry chain, no polynomial, no key (`E49C5004 ldr r5,[ip],#4` / `E0800005 add r0,r0,r5` /
`E15C0004 cmp ip,r4`). The aligned final-chunk path (`0x400183B4 beq 0x400183DC`) still sums and
tests; the `0x400183D4 beq 0x4001A1AC` guard is unreachable-taken (it is only reached when
`r6 & 3 != 0`, so `r6 - (r6 & ~3) != 0`). `0x4001A1AC` is *not* a return: it calls two progress hooks
(`0x4001B1A4`/`0x4001B1AC`, stubs returning 0 in this build), reads container
`+0x21C/+0x220/+0x224` and continues at `0x40018420` (T-119 §3.2 agrees).

**This is the only whole-file integrity check on the path.** There is no RSA, ECDSA, SHA, AES, MAC
or certificate consumer: the script pins the complete set of literal-pool code pointers reachable
from the parser + ISP driver + engine (68 values, `C21`) and asserts the known crypto entry points
of the APP are absent. This is independent corroboration of T-118's bounded negative.

### 2.3 The remaining rejects

| Reject | Site | Effect |
|---|---|---|
| storage type mismatch | `0x40018464 ldr r5,[r4,#0x214]` (= `HDR1+0x20`), `0x40018494 ldrls pc,[pc,r5,lsl#2]`, table `0x4001849C`: `{Nand, eMMC, eSD card, SPI, SPI, Nand, eSD card}`; mismatch → `"storageType %d mismatch %s\n"`, `0x4001867C b 0x4001A180` (`mov r5,#0x14`) | rc 0x14 before any write |
| size fit (disk images) | `0x400189BC blx ip` (device op 0) → `0x400189C0 cmp r0,#1` → `"Card update size not fit\n"` (`0x4009492C`) | rc 8 |
| size fit (firmware) | `0x40018AB0 blx ip` (op 0) → `0x40018AB4 cmp r0,#1` → `"Card update FW size not fit\n"` (`0x40094946`) | rc 8 |
| "header damaged" | `0x4001896C cmn r7,#3` / `bls` → `"header damaged, skip size check\n"` (size field is 0 or 0xFFFFFFFF) | check skipped, not a reject |
| DRAM parameter magic | `0x40019C3C/19C50` strlen+compare `"DRAMPAR3"`; fail → `"DRAMPARA sign err\n"` | rc 0x0F |

**On rejection** the engine unwinds to its epilogue (`0x4001A200`), `0x400172AC` prints
`"[CardUpdate]err: 0x%x\n"` (`0x4009461B`) with the code and returns it, the wrapper `0x4000FC70`
returns it to `0x40001048`, which prints `"cardISP fail %x\n"` and falls into the reboot block
`0x40001094..0x400010BC`. Nothing has been written to flash up to that point (the only calls in
`[0x4001831C,0x40018400)` are the sum helper and the read fallback; `F12`). Note the engine's
stages 3–9 are wrapped in a **3-attempt retry** (`0x40018690 mov ip,#3`, `0x4001A0CC subs` /
`0x4001A0D4 bne 0x400186C8`, log `"***** Card ISP Retry! *****"`), so a late-stage failure
re-runs the earlier writes up to three times (T-119 §5: forward-only, not transactional).

### 2.4 The wrapper (`0x4000FC70` → `0x400172AC`)

`0x4000FC70` builds a context whose byte at `+4` is `0x5A` (`E3A0305A`/`E4843004`), stores the path
at `+8`, and tail-branches (`EA001D7F`) to `0x400172AC`, which requires that marker
(`E5D53004 ldrb r3,[r5,#4]` / `E353005A` / `1A000027`), prints the banner
`"|  iCatch Card ISP Version [%s.%s]  |"` (`0x4009468B`, version literals `6500`/`0057`), resolves
the drive letter, calls `0x40016F3C(path)`, clears the marker and returns its result. The marker is
what stops a stale/foreign call from re-entering the writer; it is set and cleared entirely inside
this slice.

---

## 3. B3 — What the ISP writes

Source fields are read from the parsed container handle (T-119 §5 and the script's `E1`/`E11`
agree; every site below is a raw-word assertion):

| Stage | Source | Guard / site | Target class |
|---|---|---|---|
| 1. backup | existing device images | `0x400186E0 ldr r8,[r4,#0x264]` | **card files**: `sprintf("%s/%s", "?:/IBACKUP", "%04x.BIN")` (`0x400948A6`, `0x4009DE20`, `0x400945DC`; the drive byte `?` is patched at runtime, setter `0x4001A21C`) — persistent to the SD card, not flash |
| 2. header repair | device header | `0x40018840 tst r3,#2`, `0x400188C8 blx ip` op 3 | **NAND reserved header** (`"damage FW1 checksum1 %04x -> %04x"`, `0x40094799`) |
| 3. geometry | container `[0x74/0x78/0x7C]` | `0x400189BC` op 0 (fit) then `0x400189EC` op 1 (write) | size-fit, then the two FAT images |
| 4. **Firmware1** | container `[0x1C, 0x24)` = **the APP** | `0x40018AE0 ldr r5,[r4,#0x1c]` / `0x40018AF4 beq` / `0x40018B10 bl 0x400176CC` (index 0) | device image **0** |
| 5. Firmware2 | container `[0x2C, 0x10)` | `0x40018B38/40/44` guard, `0x40018B60` worker (index 1) | device image **1**; absent in all four containers (`0x2C = 0`) → `"keep original Firmware2"` |
| 6. resource files | HDR3 table | loop at `0x4001973C/4C`; per record `0x40018BA4`… | the two FAT volumes (drives `A:`/`B:`) |
| 7. disk images | HDR1 `+0x74/+0x78/+0x7C` | op 1 at `0x400189EC`; write `0x400433BC`, read-back `0x4004309C`, `0x40018DC8 lsl r1,ip,#9` | the two FAT volumes |
| 8. **rawC** | container `[0x20, 0x1C)` (`0x40019784`, length `0x400197DC rsb`) | guard `0x4001976C ldr r3,[r4,#0x20]` / `0x40019774 beq` | RawCBoot API (`0x4001C708`); `"update rawC."` |
| 9. DRAM parameters | container `[0x28, …)` | guard `0x40019B8C ldr r6,[r4,#0x28]`; `"DRAMPAR3"` | DRAM parameter block (device op 7) |

**The FW1 write is the recovery-critical one.** The worker reads the source offset from
`[handle+0x1C]` (`0x400176F0 E592401C`), the minimum length from `[handle+0x244]`
(`E5927244`), and the length from `0x40017618` (`[+0x24] - [+0x1C]`). It then issues device
op 2 (`0x400177CC ldr r2,[sp,#0x18]`, index), op 6 (`0x400178EC mov r0,#6`, index in r3) and
op 3 (`0x40017AE0 mov r0,#3`). The NAND op table (`0x4001BBA0 + 4*op`) maps
op 3 → `0x4002DCE8`, op 4 → `0x4002DEE0`, op 5 → `0x4002C88C`, op 6 → `0x4002C9CC`,
op 8 → `0x4002B7FC`, op 0xA → `0x4002CC34`; inside op 3 the index selects the header field:

```
4002dda8  e584601c  str  r6, [r4,#0x1c]      ; index 0 (FW1): size   -> header +0x1C
4002ddac  e1c494b2  strh sb, [r4,#0x42]      ;                cksum -> +0x42
4002ddb0  e1c4a4b4  strh sl, [r4,#0x44]      ;                        +0x44
4002de1c  e5846020  str  r6, [r4,#0x20]      ; index 1 (FW2): size   -> header +0x20
4002de20  e1c494b6  strh sb, [r4,#0x46]      ; index 1 (FW2): cksum -> +0x46
4002de24  e1c4a4b8  strh sl, [r4,#0x48]      ;                        +0x48
```

and op 4 returns exactly those fields (`0x4002DFE4 ldr r0,[r4,#0x1c]`,
`0x4002DFEC ldr r0,[r4,#0x20]`, `0x4002DFF4/0x4002E000` the two u16 sums) — the same
`0x0C/0x0D/0x0E/0x0F` selectors that T-297 mapped to `:DEF_FW1`/`:DEF_FW2`. **Consequence:**
Firmware1 (the APP) is written to image **0**, the slot whose size lives at header `+0x1C` — which
is exactly the field T-293's captured on-device header had populated (`+0x1C = 0xE38400`,
`+0x20 = 0`). The installer and the installed header agree; see §6.

**Does it ever rewrite the first stage?** Within the traced engine, **no**: the only container
regions that reach a write are bounded by the eight header words the engine consumes
`{0x10,0x14,0x18,0x1C,0x20,0x24,0x28,0x2C}` (`E11`, `E14`), the HDR1 geometry fields and the HDR3
table. The loader region `[0x200,0xA2C00)` is never referenced: no pool or
immediate `0x000A2C00`, `0x00000200`, `0x40000200` or `0x400A2C00` occurs in
`[0x40016758,0x40016C4C) ∪ [0x40016F3C,0x400173DC) ∪ [0x400173DC,0x4001831C) ∪
[0x4001831C,0x4001A1E0)` (script `E13`, 4 ranges × 4 constants, all zero hits). What is **UNKNOWN**
is whether the device-side *target* of the rawC write (`[0x20,0x1C)`, 13.25 MiB in 2.00) overlaps
the first stage's flash storage — the target address is device-side and not in this slice.

---

## 4. B4 — The relation to the official update

### 4.1 Identity, not resemblance

| Test | Result |
|---|---|
| The ISP's container magic, HDR1/HDR2/HDR3 magics and header-field offsets are the container-map's fields | `0x400944FC…` literals vs `container-map.md` §3; offsets `0x10,0x14,0x18,0x1C,0x20,0x24,0x28,0x2C` all land on the documented blocks in **4/4** files (script `B8`) |
| The ISP's only content check passes | word sum over `[0, header[0x10])` = **0** for 1.01, 1.20, 1.30 **and** 2.00 (`B4`/`B5`), computed two independent ways |
| The FW1 section is the shipped APP | 2.00 `[0x1C,0x24) = [0x8FE3D20,0x9E1C120)` has SHA-256 `80350bd2…f1d923` = the APP slice (`B19`), length `0xE38400` (`B20`) |
| The container's loader region is the shipped first stage | 2.00 `[0x200,0x240)` equals `upd[0x000,0x040)` (`B22`) |
| Negative controls | one flipped byte → sum 1; `[0,len−1)` → `0xFFFF0100`; 1 KiB prefix → nonzero; whole 2.00 file incl. trailer → `0x9CE73B94` (`B13`, `B15`, `B16`, `B14`) |

So the `.brn` is **the `FPUPDATE.DAT` container itself** — same 512-byte header, same four named
blocks, same FAT16 volumes, same component table. It is not a component of the container and not a
re-wrapped variant. (T-118 item 16 independently found the APP-side detector `0x405AE02C`
comparing `"SUNP BURN FILE"` on a card file; both stages consume the same format.)

### 4.2 Derivability

Per version, the engine's view of the file is:

| Version | content `[0x10]` | FW1 `[0x1C,0x24)` | size | word sum | HDR1 storage `[+0x20]` | volumes `[+0x74/+0x78]` |
|---|---|---|---|---|---|---|
| 1.01 | `0x9ABCE8A` | `0x8D43D20..0x9ABBF20` | `0xD78200` | 0 | 5 (`Nand`) | `0x7800000` / `0xA00000` |
| 1.20 | `0x9C2428A` | `0x8EA3D20..0x9C23320` | `0xD7F600` | 0 | 5 | same |
| 1.30 | `0x9C0C96A` | `0x8E83D20..0x9C0B920` | `0xD87C00` | 0 | 5 | same |
| 2.00 | `0x9E1D16A` | `0x8FE3D20..0x9E1C120` | `0xE38400` | 0 | 5 | same |

**A valid `.brn` is derivable from any of the four owner-supplied files by using the file as it
is** — the container already carries the loader, both volumes, the FW1 (APP) section, the
component list, the rawC payload and the DRAM parameters, and it already satisfies the magic,
storage-type and word-sum gates. Two caveats are part of the statement, not footnotes:

1. **It is version-specific by construction.** A 2.00 container writes a 2.00 APP only; the
   1.01/1.20/1.30 containers write their own APP and their own resources. Which version is
   *appropriate* for a given camera is not decidable from these bytes (container-map §1 keeps the
   labels PROVISIONAL).
2. **Nothing was derived, written or staged.** Per the standing `.brn` rule the card must never
   hold a `.brn` file; the sentence above is an analysis-only mapping of container layout to
   engine behaviour. Producing such a file, or placing one on a card, is outside this task and
   remains behind owner approval.

---

## 5. B5 — What must survive

| Dependency | Why it is required | Does a broken main leave it intact? | Evidence |
|---|---|---|---|
| **The first stage itself** (the code at `0x40000000` that runs the card path) | it *is* the recovery agent | **Yes**: the engine has no write whose source or offset is derived from the loader region `[0x200,0xA2C00)` (§3, `E13`) — the loader's flash location is not represented in the container at all | `E13`, `B21` |
| **The boot ROM's media selection + first-stage load** | nothing in either slice loads the first stage | **Yes** (a broken APP does not affect it) — but it is **UNHELD** and unverifiable here | out of slice |
| **The NAND reserved header** (signature `0xBEEF` at `+8`, `[+0x40] = 0x32`, `nrBlks`) | gates the *automatic* boot (`0x4001BD54`) | **Perturbed by the ISP itself**: stage 2 rewrites `+0x42/+0x44` via op 3 (`0x4002DDA8`, commit `0x4002DDC0 → 0x4002CD2C`), and rawC/FW1 metadata go through the same header | §2.3, §3, `F1`–`F11` |
| **The card controller + filesystem driver** | the `.brn` is read through VFS (`0x4004061C` open, `0x4004073C` read, `0x40040820` seek) | **Yes** (independent of the APP) | §2.4 |
| **The NAND device itself** (for the writes to succeed) | the only recovery route that repairs the APP is a flash write | **UNKNOWN**; a physically failing NAND defeats both the boot and the repair | out of scope |

**The important asymmetry:** the ISP depends on the reserved header *and* rewrites it. An
interrupted stage 2 can therefore corrupt the header — but a corrupt header is **itself** a route
to the card path (§1.2), so the recovery path survives its own failure; what it can lose is the
*automatic* boot, leaving a camera that boots only with a card file present. That is a strictly
weaker failure mode than "bricked", and it is the mechanism H13 would rely on.

---

## 6. T-297 U5 and U6

**U5 — does `0x400874E8` reset the SoC?** No reset sequence is visible, and the function returns:

```
400874e8  e92d4010  push {r4,lr}
400874f8  ebff8a59  bl   0x40069E64          ; (1,1)     -> strh to [0x10015800+0x86]
40087504  ebff8a56  bl   0x40069E64          ; (2,0xF)   -> strb to [0x10015000+0x871]
40087534  18bd8010  popne {r4,pc}            ; return path
40087544  ea000001  b    0x40087550
40087550  e8bd4010  pop  {r4,lr}
40087554  eaff8ac2  b    0x4006A064          ; ONE system-service call (-> 0x40069ECC)
```

`0x40069E64` writes two MMIO fields (`0x10015886`, `0x10015871`); `0x4006A064 → 0x40069ECC` is an
IPC/mailbox-shaped send (it enables bits at `[ip+0x800]`), not a documented reset-controller
write. There is **no self-branch** in `[0x400874E8,0x40087568)` (script `D28`). So the
**static** continuation after it — `0x400010C0 bl 0x40069374` → `0x400010C4 b 0x400010E4` →
`0x40001394 pop` → `0x40001398 b 0x400007F4` (monitor bootstrap) — is CONFIRMED as an edge; whether
the service message makes another core power-cycle the SoC is **UNKNOWN**. Either way the next cold
boot re-enters the chain, so B1's conclusion does not depend on it. Nothing loops back before the
card test (`D27`). The caller's MMIO writes (`[0x10005105]=0`, `[0x10000030]=8`, `[0x10000034]=8`,
`[0x10005100]=2`) remain "reset/boot-select role UNKNOWN" (T-093's wording).

**U6 — SD/eMMC/SPI arms.** On SD the auto-boot is gated by the **init result**, not by a header
check, and the header probe runs *after* the callback:

```
4001ba48  eb0018ca  bl   0x40021D78          ; SD init
4001ba50  1a000010  bne  0x4001BA98          ; init failed -> no auto-boot
4001ba64  e12fff30  blx  r0                  ; auto-boot chain
4001ba6c  eb00294c  bl   0x40025FA4          ; SD header probe (after)
```

Both outcomes return to `0x40000CD8`'s line and fall through to `0x40000D04`. The eMMC/SPI
registrant call sites (`0x4001D79C/7A8`, `0x4001DBB0/BC` per T-297) were **not** re-traced here;
since all four arms share the unconditional `b 0x40000D04`, the card-path conclusion is
medium-independent, but the *suppression* logic on eMMC/SPI is a scoped gap.

**A cross-check that sharpens T-297 U4/T297-11 (PROVISIONAL).** The installer writes the APP to
image **0** (header `+0x1C`/`+0x42`/`+0x44`), and T-293's captured on-device header has
`+0x1C = 0xE38400` (the APP), `+0x20 = 0`. Under the verbatim-header reading, the automatic boot's
literal last-resort `:DEF_FW2` (op 4 sub `0xD` = `+0x20`) would be size 0 — a guaranteed
`"file Size is 0"`. The consistent reading is that the stock boot reaches image **0** through a
`RawCBoot` record naming `:DEF_FW1`/`:MB_FW1` (T-297 §3.4's route), and the literal `:DEF_FW2` tail
call is a dead fallback on a stock camera. This is **PROVISIONAL**: it is not re-derived from the
record area (unheld); the discriminating read is T-297's existing next step (the 0x1000-byte
`RawCBoot` area, read-only).

---

## 7. Function index (tentative roles, evidence, confidence)

| VA | Role | Evidence | Confidence |
|---|---|---|---|
| `0x400009C4` | cold-boot decision + card path | T-297 §1.2; `D1`/`D2`/`D3` | validated (T-297) |
| `0x40000888` | auto-boot chain (6 `RawCBoot` + `:DEF_FW2`) | `0x4000097C..9A0`; T-297 §1.3 | validated |
| `0x4000F270` | token/path → device read → boot-thread create | `0x4000FAF4..FBD8`, `0x4000FBAC` | validated |
| `0x4001BE6C` / `0x4001BD44` | NAND registrant / RSV-header gate | `0x4001BF08`, `0x4001BD4C..58` | PASS (this task) |
| `0x40000D0C`.. | path build + `.brn` test + ISP/volatile/reboot fork | `0x4000100C..10E4` | PASS (this task) |
| `0x4000FC70` | card-ISP wrapper (marker `0x5A`) | `0x4000FC80/88/A8` | PASS |
| `0x400172AC` | card-ISP banner/entry | `0x400172B8..17398` | PASS |
| `0x40016F3C` | open/read whole file, drive parse, call engine | `0x40016F6C..17194` | PASS |
| `0x40016758` | container parser (`0x280`-byte handle) | `0x400167C4..16BD0` | PASS |
| `0x400176CC` | firmware image worker (write/read-back/metadata) | `0x400176F0..17AE8` | PASS (T-119 §5.1 agrees) |
| `0x4001831C` | CardUpdate engine (sum → storage → stages) | `0x40018330..1841C` | PASS (T-119 agrees) |
| `0x4002DCE8` / `0x4002DEE0` | NAND op 3 (header metadata write) / op 4 (header query) | `0x4002DDA8`, `0x4002DFE4` | PASS |
| `0x4002C88C` / `0x4002C9CC` | NAND op 5 (read) / op 6 (write), index → base | `0x4002C8C8/CC`, `0x4002CA30/34` | PASS |
| `0x4006B130` | additive 32-bit word sum | `E49C5004`/`E0800005`/`E15C0004` | PASS (T-118 item 9) |
| `0x400874E8` | "reset-shaped" system-service call | §6 | PROVISIONAL (role) |

Names are descriptive only; no symbol is claimed.

---

## 8. Recovery matrix

| Failure mode | Reaches card path `0x40000D0C`? | `.brn` accepted format | What the ISP rewrites | Dependencies intact | Grade |
|---|---|---|---|---|---|
| **(a)** APP image checksum mismatch (`0x4000FAF4/F8`) | **YES** — returns rc 1 at `0x4000FB08`/`0x4000FBD8`, chain exhausts, media arm returns, `0x40000D04` fall-through | `FPUPDATE.DAT` container (magic + HDR1/2/3 + word sum 0 + storage type + size fit) | FW1 (APP) + header + resources + rawC + DRAM | first stage, boot ROM, card ctrl YES; RSV header partly rewritten by the ISP itself | **PASS** |
| **(b)** size 0 / op-4/op-5 read failure (`0x4000F5F8`, `0x4000FB20`) | **YES** — same return path | same | same | same | **PASS** |
| **(c)** `RawCBoot` record → garbage (`0x4000F570`, checksum arm) | **YES** — same return path; the chain simply moves on | same | same | same | **PASS** |
| **(d)** bad NAND RSV header (`0x4001BD54`) | **YES, and without any boot attempt** — `0x4001BE58` → `0x4001BF0C` → `0x40000CDC` → `0x40000D04` | same | same (stage 2 may *repair* the header) | automatic boot suppressed; card path unaffected | **PASS** |
| **(e)** crash inside the running APP | **NO fall-through** — both images carry their own A32 vector table at `0x40000000` (`upd[0]=0xEA0000CE`, `app[0]=0xEA0003AE`), so the first stage has no return path from the APP | (irrelevant until a reset) | — | recovery depends on a reset (watchdog/APP handler) — UNKNOWN | **PASS** (negative) |
| force: `[0x10004054]` bit 7 (`0x400009E4`) | **YES**, direct | same | same | — | PASS (T-297) |
| button "skip load FW" (`0x40000C64`) | **YES**, direct | same | same | — | PASS (T-297); strap polarity UNKNOWN |

---

## 9. Negative controls, scoped negatives, blind spots

* **Word assertions:** every quoted instruction is a raw-word equality check against the
  hash-verified slice (492 checks). A one-bit mutation control (`A9`/`A10`) and a decoder control
  (`A7`/`A8`) guard the harness; a simulated SHA mismatch returns rc 2 with no analysis.
* **Container controls:** flipped byte → sum 1; `[0,len−1)` and a 1 KiB prefix → nonzero; whole
  2.00 file incl. trailer → nonzero; 1.01's whole file → 0 (it has no trailer). The sum is
  computed two independent ways and the two must agree (`B5`).
* **Direct-BL and literal-pool censuses** cover the four ISP ranges only. **Blind spots:**
  `blx`/`bx` through registers (the device ops `[obj+0x60]`, the parser's hook `[0x400A38AC]`),
  computed targets, `ldr pc`, other instruction modes, the unheld boot ROM, the unheld
  `RawCBoot` record area, and all device-side addresses. The pinned 68-value pool census is a
  *regression* invariant, not a proof that no other path exists.
* **"No write before the checksum"** is scoped to the call audit of `[0x4001831C,0x40018400)`:
  the only two calls there are the sum helper (via `sl`, `0x400183C4`/`0x400183E8`) and the read
  fallback `0x40017654` (`F12`). The device object that carries the write ops is not even loaded
  until `0x4001845C` (`0x4001A874(1)`), so no write-shaped dispatch exists before the guard.
* **"No loader write"** is scoped to the four ranges and four constants named in `E13`; a computed
  offset equal to `0xA2C00` cannot be ruled out by a constant scan (it would have to be built
  arithmetically — no such arithmetic feeds a write source: every write source is
  `buffer + container_field`, §3).
* **The `.brn` is never verified against a signature** — bounded to these two slices (T-118's
  conclusion, independently reproduced for this path). A verifier in an unheld stage is not
  excluded.
* **Op semantics** (0/1/2/3/5/6/7/0xA) are PROVISIONAL labels derived from argument shapes, log
  strings and the field each handler touches; the *mapping* of op 3/4/5/6 to header
  `+0x1C/+0x20/+0x42..+0x48` and image index 0/1 is PASS. The selected method is a runtime pointer
  (`[obj+0x60]`), so a different device object could change the meaning of an op number.

## 10. Reproduction

```sh
shasum -a 256 firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin \
              firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
python3 -I scripts/disassembly/t302_brn_recovery.py            # 492 checks, rc 0
python3 -I scripts/disassembly/t302_brn_recovery.py --summary  # deterministic digest
```

The script asserts the two slice SHA-256 values and the four container SHA-256 values before
reading any byte (rc 2 on mismatch), opens everything `O_RDONLY`, imports `xhalf` for the hash gate
and branch arithmetic, and writes nothing.

## 11. Next smallest experiment

**Not a live test, and it cannot place anything on a card:** continue the *static* trace of the
`RawCBoot` record consumer (`0x4000F514..0x4000F9EC` plus `RawCBootGet` `0x4001C78C`) to determine
whether a record can name `:DEF_FW1`/`:MB_FW1` and thereby select image 0 — i.e. resolve §6's
PROVISIONAL reading without touching hardware. It is bounded (≈0x500 bytes of code, one record
layout already described by T-297 §1.4), it uses only the held slices, and it decides whether the
stock boot and the card ISP address the *same* slot. If that trace is inconclusive, the next step is
T-297's existing read-only `RawCBoot`-area dump — still no write, no `.brn`, no flash.
