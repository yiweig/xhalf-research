# T-087 — UART peripheral and pin-mux configuration (X half 2.00 UPD + APP)

**Task:** T-087, Investigation A. **Question:** do the approved 2.00 images configure a UART
peripheral that could plausibly carry an early-boot console?
**Result class:** **UART CONFIGURATION ESTABLISHED.**
**Date:** 2026-11-14. **Offline static analysis only; no execution, no device contact, no extraction.**

**Inputs (hashes re-verified at the start of every script run):**

| Slice | Path | Size | SHA-256 |
|---|---|---|---|
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 B | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |

Container source: `firmware/original/2.00/FPUPDATE.DAT`, SHA-256
`3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.
**Address convention:** `VA = 0x40000000 + file_offset` is the image-local link mapping used by
T-012/T-015/T-018 and remains **PROVISIONAL** as a physical claim. `file_offset` is arithmetic
inside the extracted slice. UPD file offset `f` ↔ container absolute `0x200+f`; APP file offset
`f` ↔ container absolute `0x8FE3D20+f`. All ranges are end-exclusive `[start,end)`.

**Tooling:** Capstone 5.0.7 (A32, little-endian) plus task-owned scripts
`scripts/disassembly/t087_scan.py` and `scripts/disassembly/t087_verify.py`. REA/Ghidra was **not**
opened: the question reduces to exact instruction-word decoding and xrefs, and a whole-image Ghidra
import would add setting/ownership noise without adding evidence. The Ghidra-based historical
reports are not used as evidence here except where explicitly cited.

---

## 0. Bottom line

1. **Both approved images configure a console UART on their startup paths and request 115200 baud.**
   - UPD: the `MPIDR[1:0]==0` reset branch `0x40000340 → 0x40000434 → 0x400013CC` registers the entry `0x4000125C`, which
     calls `uartInit(0, 0x1C200, 0, 0)` at `0x40001274`.
   - APP: `sysAppInit` at `0x40003498` calls `uartInit(0, 0x1C200, 0, 0)` at `0x400034D0`.
2. The console UART uses a **separate register block at `0x100009xx`** (TX `0x10000918`, RX
   `0x1000091C`, status `0x10000911`, divisor `0x10000914`, enables `0x10000901/0x10000910`).
   It is **not** programmed through the `hal_peripheral_uart` instances whose registers are at
   `0x100042A0/0x100042D0/0x100047A0`.
3. The console path is connected to **installed output/putchar and monitor-input hooks**, not merely
   to a capability:
   - output: console put hook `0x40079EB4 → 0x40079DE4 → [struct+0x18] = 0x40087CF8 → strb to 0x10000918`;
   - input: `uartInit` channel 0 installs `0x4007A1F8` into the monitor read hook `0x4007AAB0`.
4. The three peripheral UARTs **do have** an explicit pin-mux/format/enable driver
   (`hal_peripheral_uart.c`) and pin-configuration registers `0x10004048/0x1000404C`, but in the
   approved images their initialization is reached only from **diagnostic/self-test paths**, not from
   `sysAppInit` or the UPD reset path.
5. The `PeriUART0Rx/1Rx/2Rx` strings are **not** pin names and not free-floating: they are consumed as
   IRQ-name arguments by the peripheral-UART IRQ registration at UPD `0x400726D8` and APP
   `0x40099458`.
6. **No PCB pad, SoC ball, voltage or actual on-device output is claimed.** The Linux
   `console=ttyS0,115200` argument is a separate secondary-core chain (T-018) and is not used as
   evidence for the main boot chain.

---

## 1. Claim table

| ID | Claim | Verdict | Evidence |
|---|---|---|---|
| **T087-1** | Both input slices match the recorded sizes/SHA-256; nothing was written under `firmware/` | **PASS** | `t087_scan.py hash`, `t087_verify.py` re-hash and exit 2 on mismatch |
| **T087-2** | UPD configures a console UART on the CPU0 reset path at requested 115200 | **PASS** | §2.1; `0x4000126C` literal `0x1C200`; `0x40001274 bl 0x40079F18`; reset edges |
| **T087-3** | APP configures the same console UART block from `sysAppInit` at requested 115200 | **PASS** | §2.2; `0x400034C8` literal; `0x400034D0 bl 0x4000E2E8`; `0x4000E404 bl 0x4002A548` |
| **T087-4** | Console output reaches the TX register `0x10000918` through installed hooks | **PASS** | §2.3; `0x40079EE8 b 0x40079DE4`; `0x40079E24 blx r3`; `0x40087D54 strb [r5,#0x918]` |
| **T087-5** | Channel-0 init installs the monitor read hook; no other writer found in the image | **PASS (bounded)** | §2.4; `0x4007AAE8` only caller `0x4007A05C`; hook `0x4007AAB0` reads `0x400BA7D0` |
| **T087-6** | A separate three-instance peripheral UART block exists at `0x100042A0/0x100042D0/0x100047A0` with pin-config regs `0x10004048/0x1000404C` | **PASS (register addresses) / PROVISIONAL (block bases)** | §3 |
| **T087-7** | Peripheral-UART initialization is **not** on the observed startup paths | **PASS (scoped negative)** | §3.4; UPD pin-mux entry has 0 direct callers; APP init callers are diagnostic only |
| **T087-8** | `PeriUART*` strings are IRQ names consumed by the peripheral driver, not function pointers | **PASS** | §4; `0x400726D8-0x400726E4` loads name into `r0`, calls `0x4008281C` |
| **T087-9** | Any UART serves the wireless/Bluetooth module | **INCONCLUSIVE / no positive evidence** | §3.5; no startup edge to any peripheral UART; a different host interface remains possible |
| **T087-10** | Linux `console=ttyS0` explains the observed UART configuration | **FAIL as an explanation** | A32 reset/`sysAppInit` code configures the UART independently; Linux cmdline is an ATAG (T-018) |
| **T087-11** | Exact divisor/line rate and logic voltage | **UNKNOWN** | Divisor is computed at runtime from a clock read; no electrical evidence |

---

## 2. Console UART — instruction-level trace

### 2.1 UPD stage (before boot selection)

**Reset → console-task registration.** `MPIDR[1:0]==0` selects the branch that reaches `0x40000434`;
the other cores poll `0x100002F0` and jump through a runtime-supplied address.

```
0x40000000  ce0000ea  b   #0x40000340          ; vector word 0 (T-012)
0x400003c0  b00f10ee  mrc p15,0,r0,c0,c0,5     ; MPIDR
0x400003c4  030010e3  tst r0,#3
0x400003c8  0000001a  bne #0x400003d0          ; non-CPU0 path polls 0x100002f0
0x400003cc  0d0000ea  b   #0x40000408          ; CPU0 path
...
0x4000042c  010000eb  bl  #0x40000438
0x40000430  0000a0e3  mov r0,#0
0x40000434  e40300ea  b   #0x400013cc
0x400013f0  08009fe5  ldr r0,[pc,#8]           ; pool 0x40001400 = 0x4000125c
0x400013f4  0840bde8  pop {r3,lr}
0x400013f8  840302ea  b   #0x40082210          ; hand entry to the boot dispatch
```

`0x40082210` stores `r0` (`0x4000125C`) into `0x400BB81C` and branches into the boot/dispatch code
(`0x4008436C`). The boot path passes the stored word to `0x40082374`, which posts it as a message to
the queue at `0x400BB820`:

```
0x40082228  ldr r3,=0x400bb81c
0x40082234  ldr r0,[r3]         ; stored entry 0x4000125c
0x40082238  bl  #0x40082374     ; post it
0x40082334  push {r0,r1,r2,lr}
0x4008233c  ldr r2,=0x400bb820
0x40082340  mov ip,r0
0x40082344  ldr r0,[r2]
0x40082360  str ip,[sp]         ; message payload = 0x4000125c
0x40082364  bl  #0x40082660     ; enqueue
```

A queue-consumer function at `0x4008224C` (its address is also stored at `0x40082310`) reads that
queue and executes the message word:

```
0x40082260  bl  #0x400826bc     ; dequeue
0x40082274  blx r3              ; execute payload (entry 0x4000125c)
```

The exact scheduling order is **not proven**, but the console initializer is registered **on the
reset path** and handed to an indirect dispatch that contains an execution site. The boot selector
at `0x40001388` is a separate later function; it is not on the path that registers the initializer.

**Console entry `0x4000125C` (task/init function):**

```
0x40001260  bl  #0x4007a840                 ; stream/console subsystem init
0x40001264  mov r0,#0                       ; channel 0
0x40001268  mov r3,r0                       ; arg4 = 0
0x4000126c  ldr r1,[pc,#0x128]              ; pool 0x4000139c = 0x1c200 (115200)
0x40001270  mov r2,r0                       ; arg3 = 0
0x40001274  bl  #0x40079f18                 ; uartInit(0, 115200, 0, 0)
0x40001278  ldr r0,=0x400875e8              ; console write-buffer routine
0x4000127c  bl  #0x4007ac44
0x40001280  ldr r0,=0x40087768              ; single-character console writer
0x40001284  bl  #0x4007aa54
0x40001288  bl  #0x4007ffe4
0x40001290  ldr r0,=0x4008f19e
0x40001294  bl  #0x4007ac04                 ; printf (boot banner path follows)
```

**`uartInit` at `0x40079F18`** builds a 0x24-byte per-channel struct at `0x400BA67C` (BSS), stores the
requested baud at `+8`, and for `channel == 0` installs the console hooks:

```
0x4007a048  cmp r4,#0
0x4007a04c  bne #0x4007a06c               ; hooks only for channel 0
0x4007a050  ldr r0,=0x40079eb4
0x4007a054  bl  #0x4007aa98               ; put hook -> 0x400BA7C0
0x4007a058  ldr r0,=0x4007a1f8
0x4007a05c  bl  #0x4007aae8               ; read hook -> 0x400BA7D0
0x4007a060  ldr r0,=0x40079e70
0x4007a064  bl  #0x4007ab34               ; write hook -> 0x400BA7D4
```

Both struct bases are beyond the end of their image files (UPD file ends at VA `0x400A2A00`;
APP file ends at `0x40E38400`), so the device-pointer slots (`0x400BA6EC`, `0x40E49114`) lie in
BSS and are expected zero at cold start (the BSS zero-fill itself is not traced here); the
channel-0 default open is therefore the initial path. The open routine `0x40087D6C`
rejects any channel other than 0 (`0x40087D70 ldrb r3,[r0]; 0x40087D7C bne`) and programs the
console block:

```
0x40087d80  ldr  r5,[r0,#8]                 ; requested baud = 115200
0x40087d84  ldr  r2,=0x42c1d80              ; nominal 70,000,000 (default only)
0x40087d88  mov  r6,#0x10000000
0x40087d8c  udiv r2,r2,r5                   ; struct field = 70e6/115200
0x40087d90  str  r2,[r0,#0x14]
0x40087da0  strb r2,[r6,#0x832]             ; 1
0x40087da4  strb r3,[r6,#0x832]             ; 0  (pulse)
0x40087dc0  mov  r3,#0x40000
0x40087dc4  str  r3,[r6,#0x810]             ; auxiliary control block
0x40087dc8  bl   #0x40079c44                ; read runtime UART clock (0x10000097/0x100000a6)
0x40087dcc  add  r0,r0,r5,lsr #1            ; clock + baud/2
0x40087dd0  udiv r5,r0,r5
0x40087ddc  sub  r5,r5,#1                   ; divisor = round(clock/baud) - 1
0x40087de0  str  r5,[r3,#0x914]             ; DIVISOR register
0x40087de4  strb r2,[r3,#0x910]             ; enable
0x40087de8  strb r2,[r3,#0x901]             ; enable
0x40087df0  str  r3,[r4,#0x20]              ; TX/RX context = 0x10000000
0x40087dfc  ldr  r3,=0x40087cf8
0x40087e00  str  r3,[r4,#0x18]              ; console TX callback
```

**Consequence:** the requested baud is 115200, but the **actual divisor is runtime-derived** from the
clock returned by `0x40079C44`; the nominal 70 MHz literal is not the final value. The effective line
rate is therefore **not established statically** (T087-11).

### 2.2 APP stage (`sysAppInit`)

```
0x40003498  push {r3,r4,r5,lr}             ; sysAppInit (T-018 T018-5)
...
0x400034c0  mov r0,#0
0x400034c4  mov r3,r0
0x400034c8  ldr r1,[pc,#0x284]             ; pool 0x40003754 = 0x1c200
0x400034cc  mov r2,r0
0x400034d0  bl  #0x4000e2e8               ; uartInit(0, 115200, 0, 0)
...
0x400034e0  ldr r0,=0x40ada727 'main.c'
0x400034e4  movw r1,#0x2a1
...
0x40003514  ldrh r3,[r5,#0x324]            ; 0x10000324
0x40003518  cmp r3,#0xd8
```

The APP `uartInit` at `0x4000E2E8` is the same design as the UPD one (struct base `0x40E490A4`,
stride 0x24; baud at `+8`; channel-0-only hook install at `0x4000E420/42C/434`). It calls the console
open at `0x4002A548`:

```
0x4000e400  mov r0,r3
0x4000e404  bl  #0x4002a548               ; console device open
0x4002a548  push {r4,r5,r6,lr}
0x4002a54c  ldrb r3,[r0]
0x4002a550  cmp r3,#0
0x4002a558  bne #0x4002a5e4               ; only channel 0
0x4002a55c  ldr r5,[r0,#8]                ; baud
0x4002a564  mov r6,#0x10000000
0x4002a568  udiv r2,r2,r5                 ; 0x42c1d80 / baud
0x4002a57c  strb r2,[r6,#0x832]           ; pulse
0x4002a580  strb r3,[r6,#0x832]
0x4002a5a0  str r3,[r6,#0x810]
0x4002a5a4  bl  #0x400586b4                ; runtime clock
0x4002a5a8  add r0,r0,r5,lsr #1
0x4002a5ac  udiv r5,r0,r5
0x4002a5b8  sub r5,r5,#1
0x4002a5bc  str r5,[r3,#0x914]             ; DIVISOR
0x4002a5c0  strb r2,[r3,#0x910]
0x4002a5c4  strb r2,[r3,#0x901]
0x4002a5d8  ldr r3,=0x4002a4d4
0x4002a5dc  str r3,[r4,#0x18]              ; console TX callback
```

### 2.3 Output path (both stages)

**UPD:**

```
0x40001278  ldr r0,=0x400875e8             ; console write-buffer routine
0x4000127c  bl  #0x4007ac44                ; install it as an output routine
0x4008759c  bl  #0x4007a9d4                ; drain one buffered byte to put hook
0x4007a9d8  ldr r3,=0x400ba7c0             ; [0x400ba7c0] = 0x40079eb4
0x4007a9e8  blx r3                         ; console put hook
0x40079eb4  ldr r3,=0x400ba67c
0x40079ee8  b   #0x40079de4                ; -> uartPutc
0x40079de4  ...                            ; channel r0, byte r1
0x40079e1c  ldr r3,[r4,#0x18]              ; TX callback
0x40079e20  ldr r0,[r4,#0x20]              ; context 0x10000000
0x40079e24  blx r3
0x40087cf8  push {r4,r5,r6,lr}             ; console TX
0x40087d54  strb r3,[r5,#0x918]            ; TX DATA
```

**APP:** the same chain exists with `0x4000E284` (put hook) → `0x4000E1B4` (putc) → `[struct+0x18] =
0x4002A4D4` → `0x4002A530 strb r3,[r5,#0x918]`.

The buffered drain (`0x400875E8` → `0x4007A9D4` → `0x400BA7C0`) is direct in the quoted
instructions; which higher-level formatter calls `0x400875E8` on every printf is not traced here.
The link from the put hook to the TX register is direct.

### 2.4 Input / monitor path

- `uartInit` channel 0 installs `0x4007A1F8` as the read hook at `0x400BA7D0` (`0x4007AAE8`).
- The monitor's read hook `0x4007AAB0` (identified in T-072 §2.3) reads `[0x400BA7CC+4]` and calls
  it (`0x4007AAC8 ldr r3,[r3,#4]; 0x4007AAD4 blx r3`).
- `0x4007A1F8` falls back to `0x4007A18C`, which reads the per-channel queue; for channel 0 it can
  call `[0x400BA67C+0x7C]` (`0x4007A1CC-0x4007A1DC`).
- The RX side of the console block is visible at `0x40087C8C`: poll `0x10000911` bit 2, read
  `0x1000091C`, feed the stream (`0x40087CA4 ldrb r1,[r4,#0x91c]`).

**Gap:** the queue producer (RX ISR) is not traced to `0x1000091C` in this task. The hook installation
and the register-level RX routine are direct; the ISR-to-queue edge is **UNKNOWN**.

### 2.5 `uartfw` re-initialises the same console UART

`0x4000DE30` calls `uartInit(0, 0x1C200, 0, 0x4000B8B4)` after printing
`Filename[%s],Dram[0x%x]` and `Uart Baud[%d] tx[0x%x] rx[0x%x]`. This is the `uartfw <file> <addr>`
loader path (T-031/T-072): a **data ingress** over the console UART, not a separate device.

---

## 3. Peripheral UART block (`hal_peripheral_uart.c`)

### 3.1 Register addresses actually used (instruction operands)

| Driver instance | Mode/control | Divisor | Mux-mode byte | TX data | RX data | Status used by driver |
|---|---|---|---|---|---|---|
| hw0 | `0x100042a0` | `0x100042a2` | `0x100042aa` | `0x100042b4` | `0x100042b8` | `0x10004008` bits 0/2 |
| hw1 | `0x100042d0` | `0x100042d2` | `0x100042da` | `0x100042e4` | `0x100042e8` | `0x10004008` bits 8/10 |
| hw2 | `0x100047a0` | `0x100047a2` | `0x100047aa` | `0x100047b4` | `0x100047b8` | `0x10004708` bits 0/2 |

**Block bases** `0x100042A0`, `0x100042D0`, `0x100047A0` are **derived** from the observed `+0x00/+0x02/
+0x0A/+0x14/+0x18` offsets and the 0x30 stride between hw0/hw1; the **register addresses themselves**
are direct instruction operands and are CONFIRMED. Do not read these as pad/ball assignments.

Representative APP instructions (UPD equivalents are at the offsets listed in §3.3):

```
0x400ae05c  ldr r7,=0x10004008            ; hw0/hw1 status
0x400ae060  ldr r5,=0x100042b4            ; hw0 TX
0x400ae06c  ldr r5,=0x100042e4            ; hw1 TX
0x400ae078  ldr r7,=0x10004708            ; hw2 status
0x400ae07c  ldr r5,=0x100047b4            ; hw2 TX
0x400adf20  ldrb r0,[r3,#0x2b8]           ; hw0 RX poll
0x400adf3c  ldrb r0,[r3,#0x2e8]           ; hw1 RX poll
0x400adf58  ldrb r0,[r3,#0x7b8]           ; hw2 RX poll
0x400ae0c0  ldr r3,[sb,r4,lsl #2]         ; per-channel timeout array
```

### 3.2 Pin-mux / pin-configuration inventory

The driver's own error string at `0x4009BE2D` is `Err: UART#%d pinMux %d\n`; the function that can
reach it is UPD `0x40078E68` and APP `0x400ADCEC`. The pin-config registers are `0x10004048` and
`0x1000404C`. The helper functions compute
`[R] = ([R] & ~mask) | (arg0 & mask)`; in every pin-mux call `arg0 = 0`, so they **clear** the mask
bits:

```
UPD 0x40073474/0x400734AC     APP 0x4002B4B8/0x4002B4F0
  ldr r2,[r3,#0x48/0x4c]        ldr r2,[r3,#0x48/0x4c]
  bic r2,r2,r4                  bic r2,r2,r4
  orr r4,r2,r5                  orr r4,r2,r5
  str r4,[r3,#0x48/0x4c]        str r4,[r3,#0x48/0x4c]
```

| Stage | API/hw channel | Mux arg | Helper call site | Register | Mask cleared | Mode byte store |
|---|---|---|---|---|---|---|
| UPD | hw0 | 0 | `0x40078EAC → 0x40073474` | `0x10004048` | `0x0060000C` | `0x40078EF0 strb [..,#0x2AA]` |
| UPD | hw0 | 1 | `0x40078EA8/AC → 0x40073474` | `0x10004048` | `0xF0000000` | same |
| UPD | hw0 | 2 | `0x40078EC4 → 0x400734AC` | `0x1000404C` | `0x00001E00` | same |
| UPD | hw0 | 3 | `0x40078ED8 → 0x40078EAC` | `0x10004048` | `0x00600018` | same |
| UPD | hw1 | 0 | `0x40078F08 → 0x40073474` | `0x10004048` | `0x0F000000` | `0x40078F2C strb [..,#0x2DA]` |
| UPD | hw1 | 1 | `0x40078F20 → 0x400734AC` | `0x1000404C` | `0x0003C000` | same |
| UPD | hw2 | 0 | `0x40078F44 → 0x400734AC` | `0x1000404C` | `0x00006600` | `0x40078F78 strb [..,#0x7AA]` |
| UPD | hw2 | 1 | `0x40078F5C → 0x400734AC` | `0x1000404C` | `0x00F00000` | same |
| APP | hw0 | 0 | `0x400ADD30 → 0x4002B4B8` | `0x10004048` | `0x0060000C` | `0x400ADD74 strb [..,#0x2AA]` |
| APP | hw0 | 1 | `0x400ADD2C/30 → 0x4002B4B8` | `0x10004048` | `0xF0000000` | same |
| APP | hw0 | 2 | `0x400ADD48 → 0x4002B4F0` | `0x1000404C` | `0x00001E00` | same |
| APP | hw0 | 3 | `0x400ADD58 → 0x400ADD30` | `0x10004048` | `0x00600018` | same |
| APP | hw1 | 0 | `0x400ADD8C → 0x4002B4B8` | `0x10004048` | `0x0F000000` | `0x400ADDB0 strb [..,#0x2DA]` |
| APP | hw1 | 1 | `0x400ADDA4 → 0x4002B4F0` | `0x1000404C` | `0x0003C000` | same |
| APP | hw2 | 0 | `0x400ADDC8 → 0x4002B4F0` | `0x1000404C` | `0x00006600` | `0x400ADDFC strb [..,#0x7AA]` |
| APP | hw2 | 1 | `0x400ADDE0 → 0x4002B4F0` | `0x1000404C` | `0x00F00000` | same |

Both stages additionally do, for hw2 mux 1 only:

```
0x40078F64/0x40078F6C (UPD)   0x400ADDE4/0x400ADDF0 (APP)
  ldrb r2,[0x1000010C]
  orr  r2,r2,#0x0F
  strb r2,[0x1000010C]
```

**Console pin-mux absence (scoped):** the console open functions (`0x40087D6C`, `0x40087E28`,
`0x4002A548`, `0x4002A604`) contain **no access to `0x10004048` or `0x1000404C`**. They write a small
auxiliary block at `0x10000810`, `0x10000818`, `0x10000832`, and the `0x100009xx` registers. Whether
`0x100008xx` is a pad/clock control is **UNKNOWN**; it is not the pin-config register pair used by
`hal_peripheral_uart`.

### 3.3 APP peripheral-UART init sequence (diagnostic path only)

`0x400C4DEC` (API channel 1..3 → hw index 0..2) performs:

```
0x400c4e30  bl 0x400adcec              ; pin-mux(hw, table 0x40D6C768[api_ch])
0x400c4e3c  bl 0x400ad980              ; divisor(hw, baud)
0x400c4e48  bl 0x400ada14              ; format (r1 = 8)
0x400c4e54  bl 0x400adba8              ; parity/settings (r1 = 0)
0x400c4e68  bl 0x400adc2c              ; stop/format (r1 = table2[ch]<<2)
0x400c4e74  bl 0x400adc8c              ; setting (r1 = 2)
0x400c4e80  bl 0x400ade28              ; enable(hw, 1)
0x400c4e8c  bl 0x400993d8              ; IRQ registration/enable(hw, 1)
```

Pin-mux mode table `0x40D6C768` = `[0, 1, 0, 0, ...]`; indexed by the API channel (1..3) this gives
hw0→1, hw1→0, hw2→0. The second table `0x40E6966C` is in BSS (beyond the file), so its values are
runtime-initialised and not statically known.

### 3.4 Reachability: **not** on the observed startup paths

| Search | Result |
|---|---|
| Direct `B`/`BL` callers of UPD pin-mux entry `0x40078E68` | **none** |
| Direct `B`/`BL` callers of UPD peripheral enable `0x40079580` | **none** |
| Direct `B`/`BL` callers of UPD TX buffer `0x400793F4` / read `0x40079458` | **none** |
| Direct callers of APP peripheral init `0x400C4DEC` | `0x400BA9A0` (UART self-test), `0x40342638`, `0x40342740`, `0x4034284C` (shell command handlers) |
| Any of those inside `sysAppInit` `[0x40003498,0x4000374C)` | **no** |

The APP callers are the diagnostic command `UARTSp5k [channel]` (`0x40B5BC19`) and a one-shot self-test
that sends `"24009\r\n"` (`0x400BA95C`). They are **not** startup code.

**Blind spots (stated, not hidden):** direct-call scans cannot see indirect dispatch through a
command/task table, computed function pointers, Thumb mode, or code outside these two slices. The
negative is therefore "no startup edge found in the approved slices by direct-call and literal-pointer
search", not "these UARTs are never used".

### 3.5 Wireless/Bluetooth question

No startup edge to any `hal_peripheral_uart` instance was found. The only initialized UART on a
startup path is the console block at `0x100009xx`. No instruction in either slice ties that block or
the peripheral instances to the wireless module. **No positive evidence** that any UART serves the
AP6256 Bluetooth host interface; a different, undocumented host interface remains possible. This is a
scoped negative, not a hardware claim.

---

## 4. `PeriUART0Rx/1Rx/2Rx` are IRQ names, not pin names

UPD string block: `0x4009B9E6 "PeriUART0Rx"`, `+0xC "PeriUART1Rx"`, `+0x18 "PeriUART2Rx"`.
The only 4-aligned pointer to each is the three-word array at `0x400A2394`:

```
0x400a2394  0x4009b9e6   ; "PeriUART0Rx"
0x400a2398  0x4009b9f2   ; "PeriUART1Rx"
0x400a239c  0x4009b9fe   ; "PeriUART2Rx"
```

The consumer is the peripheral-UART IRQ registration at `0x40072658`:

```
0x400726d8  ldr r3,=0x400a2394
0x400726dc  ldr r0,[r3,r6,lsl #2]     ; name pointer into r0 (argument)
0x400726e0  bl  #0x4008281c           ; register IRQ with that name
0x400726e4  str r0,[r4,#0x68]         ; returned handle
```

There is no `blx r0` between the load and the call: the pointer is **data passed as an argument**, not
a function pointer. APP has the same structure with table `0x40D65EBC` and consumer `0x40099458`.

This overturns the T-085 hypothesis that `PeriUARTnRx` are pin-mux function identifiers: they are
**RX-interrupt names** for the peripheral UART instances. The pin-mux evidence is the separate
`0x10004048/0x1000404C` writes in §3.2, not the strings.

---

## 5. Falsification tests

| Test | Outcome | Basis |
|---|---|---|
| **(a)** Strings are unused generic SDK remnants | **Contradicted as a blanket statement; partially supported for the UPD peripheral driver** | Console code executes and writes real registers; `PeriUART*` strings are consumed as IRQ names (§4). But the UPD peripheral-UART data path has no reachable caller (§3.4). |
| **(b)** UART configured only for application diagnostics | **Contradicted for the console; supported for the three peripheral UARTs** | Console init is on the UPD reset path and in APP `sysAppInit`; peripheral init is diagnostic-only (§3.4). |
| **(c)** UART used solely by an internal peripheral | **Not supported** | The initialized console path is a printf/monitor/`uartfw` path; no wireless linkage found (§3.5). |
| **(d)** UART init exists only in the Linux secondary-core chain | **Contradicted** | A32 reset and `sysAppInit` code programs the console block directly; the Linux `console=ttyS0` ATAG is separate (T-018 T018-7/T018-8). |
| **(e)** A predecessor/boot ROM configures the early console, leaving nothing relevant in these images | **Contradicted as "nothing relevant"; earlier-stage configuration remains possible** | Both images compute a divisor, enable the block, and install TX/RX callbacks. Whether a boot ROM also prints is outside the approved scope. |

---

## 6. Negative controls and method limits

1. **Literal scans are not access scans.** APP contains **no** literal `0x10000918`, yet
   `0x4002A530` writes it as `[base + 0x918]` with `base = 0x10000000`. Any conclusion from
   "no literal xref" alone would be wrong (`t087_verify.py` V9a/V9b).
2. **A data pointer is not a call target.** `0x400A2394` holds string pointers; the consumer loads
   one into `r0` and calls a registration function, not the pointer (`V7e`).
3. **Presence is not reachability.** The UPD pin-mux driver exists but has no direct caller
   (`V8a`); the APP peripheral init callers are diagnostic handlers (`V8b`).
4. **A branch target can be an interior entry.** The pin-mux functions begin with `cmp` before
   `push` (`0x40078E68`, `0x400ADCEC`); scanning only for `push`-preceded entries would miss them.
5. **The register block and the stream channel are different numbering spaces.** "Channel 0" in
   `uartInit` is the console stream; it is not hardware `PeriUART0`. Keep them separate.
6. **Unresolved links are marked:** the console stream drain task and the RX ISR-to-queue producer
   are not fully traced; the actual divisor depends on a runtime clock read.

---

## 7. Per-UART instance map (summary)

| Instance | Base / key registers | Init site | Startup reachability | Consumers |
|---|---|---|---|---|
| **Console UART** (stream ch0) | block `0x100009xx`; TX `0x10000918`, RX `0x1000091c`, status `0x10000911`, divisor `0x10000914`, enables `0x10000901/0x10000910`; aux `0x10000810/0x10000818/0x10000832` | UPD `0x4000125C → 0x40079F18(0,115200,0,0) → 0x40087D6C`; APP `0x40003498 → 0x4000E2E8(0,115200,0,0) → 0x4002A548` | **Yes**: UPD CPU0 reset chain; APP `sysAppInit` | printf/putchar, monitor input hook, `uartfw` data ingress |
| Peripheral hw0 | `0x100042a0/.a2/.aa/.b4/.b8`; status `0x10004008` | APP `0x400C4DEC` (ch1) → `0x400ADCEC`/`0x400AD980`/`0x400ADE28` | **No startup edge found**; diagnostic/self-test only | `UARTSp5k`, UART receive buffer |
| Peripheral hw1 | `0x100042d0/.d2/.da/.e4/.e8`; status `0x10004008` | same (ch2) | **No startup edge found** | same |
| Peripheral hw2 | `0x100047a0/.a2/.aa/.b4/.b8`; status `0x10004708` | same (ch3) | **No startup edge found** | same |

---

## 8. What remains UNKNOWN

1. **Physical pad/ball and logic level** of the console UART. No PCB, schematic or electrical evidence
   is used. Do not map `0x100009xx` or any `PeriUARTn` number to a pad.
2. **Actual line rate.** The code requests 115200 and computes `round(clock/baud)-1` from a runtime
   clock read; the effective rate is not statically fixed. Do not claim 115200 8N1 on the wire.
3. **Actual on-device execution.** Reachability is static. The UPD registration path dispatches
   indirectly; the camera may take a different reset branch or the console may be unused in a given
   boot.
4. **RX ISR-to-queue producer** and the console stream drain task.
5. **Semantics of `0x10000810/0x10000818/0x10000832`** (clock/reset vs pad control).
6. **Wireless/Bluetooth host interface.** No positive UART linkage was found; a different interface
   or a stage outside these slices remains possible.
7. **Whether the Linux `ttyS0` maps to the same `0x100009xx` block.** Not established and not needed
   for the main-chain claim.

---

## 9. What T-089 must re-derive independently

1. The UPD reset edges `0x40000000 → 0x40000340 → 0x40000434 → 0x400013CC`, the literal
   `0x40001400 = 0x4000125C`, and the indirect dispatch through `0x40082210` (ordering not proven).
2. The exact argument words at `0x40001264-0x40001274` and `0x400034C0-0x400034D0` (channel 0,
   `0x1C200`, zeros) and the pool values.
3. The channel-0 guard and the three hook installers (`0x4007AA98/AAE8/AB34`), and whether any later
   writer overwrites `0x400BA7C0/D0` (this task found none by direct call).
4. The console open arithmetic at `0x40087D6C` / `0x4002A548`: the runtime clock call, the
   `+baud/2`, `udiv`, `-1` sequence, and the `0x10000914` store. Do not accept a numeric divisor
   without re-deriving it.
5. The distinction between `0x100009xx` (console) and `0x100042A0/0x100042D0/0x100047A0`
   (`hal_peripheral_uart`), including the status registers `0x10004008`/`0x10004708`.
6. The pin-config helpers' semantics `[R] = ([R] & ~mask) | (arg0 & mask)` with `arg0 = 0`, and all
   mask values in §3.2.
7. The scoped negatives: zero direct callers of UPD `0x40078E68`/`0x40079580`; APP `0x400C4DEC`
   callers only `0x400BA9A0`/`0x40342638`/`0x40342740`/`0x4034284C`; no `sysAppInit` edge.
8. The `PeriUART*` consumer interpretation: name → `r0` → `bl 0x4008281C`, no `blx r0`.

---

## 10. Reproduction

```bash
cd <repo root>

# hashes + decoder self-test (exit 0)
python3 scripts/disassembly/t087_scan.py hash
python3 scripts/disassembly/t087_scan.py selftest

# full claim assertions (exit 0; 74 checks incl. 4 negative controls)
python3 scripts/disassembly/t087_verify.py

# spot checks
python3 scripts/disassembly/t087_scan.py dump upd 0x4000125c 0x400012a0
python3 scripts/disassembly/t087_scan.py dump upd 0x40087d6c 0x40087e30
python3 scripts/disassembly/t087_scan.py dump app 0x40003498 0x400034e0
python3 scripts/disassembly/t087_scan.py dump app 0x4002a548 0x4002a604
python3 scripts/disassembly/t087_scan.py dump upd 0x40078e68 0x40078f80
python3 scripts/disassembly/t087_scan.py dump app 0x400adcec 0x400ade00
python3 scripts/disassembly/t087_scan.py calls upd 0x40078e68
python3 scripts/disassembly/t087_scan.py calls app 0x400c4dec
```

**Artifacts written by this task:**
- `research/disassembly/uart-pinmux-and-initialization.md` (this report)
- `scripts/disassembly/t087_scan.py` (scan primitives; `selftest` PASS)
- `scripts/disassembly/t087_verify.py` (all checks PASS, exit 0)

No firmware, extracted component, shared ledger or prior report was modified.

---

## 11. Key address cross-reference

| Stage | Object | VA | File offset | Container absolute |
|---|---|---|---|---|
| UPD | reset entry | `0x40000340` | `0x000340` | `0x00000540` |
| UPD | reset→registration branch | `0x40000434` | `0x000434` | `0x00000634` |
| UPD | console-task registration | `0x400013cc` | `0x0013cc` | `0x000015cc` |
| UPD | console init entry | `0x4000125c` | `0x00125c` | `0x0000145c` |
| UPD | `uartInit` call | `0x40001274` | `0x001274` | `0x00001474` |
| UPD | 115200 literal | `0x4000139c` | `0x00139c` | `0x0000159c` |
| UPD | `uartInit` / stream init | `0x40079f18` | `0x079f18` | `0x0007a118` |
| UPD | console device open | `0x40087d6c` | `0x087d6c` | `0x00087f6c` |
| UPD | console TX entry | `0x40087cf8` | `0x087cf8` | `0x00087ef8` |
| UPD | console RX read | `0x40087c8c` | `0x087c8c` | `0x00087e8c` |
| UPD | console RX setup | `0x40087e28` | `0x087e28` | `0x00088028` |
| UPD | monitor read hook | `0x4007aab0` | `0x07aab0` | `0x0007acb0` |
| UPD | peripheral pin-mux | `0x40078e68` | `0x078e68` | `0x00079068` |
| UPD | peripheral enable | `0x40079580` | `0x079580` | `0x00079780` |
| UPD | peripheral IRQ registration | `0x40072658` | `0x072658` | `0x00072858` |
| UPD | `PeriUART` name table | `0x400a2394` | `0x0a2394` | `0x000a2594` |
| APP | `sysAppInit` | `0x40003498` | `0x003498` | `0x08fe71b8` |
| APP | 115200 literal load | `0x400034c8` | `0x0034c8` | `0x08fe71e8` |
| APP | `uartInit` call | `0x400034d0` | `0x0034d0` | `0x08fe71f0` |
| APP | `uartInit` | `0x4000e2e8` | `0x00e2e8` | `0x08ff2008` |
| APP | console open call | `0x4000e404` | `0x00e404` | `0x08ff2124` |
| APP | console device open | `0x4002a548` | `0x02a548` | `0x0900e268` |
| APP | console TX entry | `0x4002a4d4` | `0x02a4d4` | `0x0900e1f4` |
| APP | console RX read | `0x4002a468` | `0x02a468` | `0x0900e188` |
| APP | console RX setup | `0x4002a604` | `0x02a604` | `0x0900e324` |
| APP | peripheral pin-mux | `0x400adcec` | `0x0adcec` | `0x09091a0c` |
| APP | peripheral init | `0x400c4dec` | `0x0c4dec` | `0x090a8b0c` |
| APP | UART self-test | `0x400ba95c` | `0x0ba95c` | `0x0909e67c` |
| APP | `PeriUART` name table | `0x40d65ebc` | `0xd65ebc` | `0x09d49bdc` |
