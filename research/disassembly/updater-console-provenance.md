# T-088 — Updater command-monitor transport provenance (X half 2.00 UPD)

**Task:** T-088, Investigation B (fresh investigator; sibling T-087 pin-mux not consulted).
**Question:** What supplies command-line input to the updater's registered command monitor?
**Artifact:** `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`
**SHA-256:** `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` (re-verified on every run)
**Size:** 666 112 bytes (0xA2A00). Mapping VA = 0x40000000 + file offset — **PROVISIONAL** link mapping (T-072); physical placement UNKNOWN.
**Date:** 2026-11-14. **Tools:** local Python 3.11 + capstone 5.0.7, read-only (`scripts/disassembly/t088_*`). No REA, no network, no execution, no device I/O.

All ranges are source-file byte ranges `[start, end)`, end-exclusive. `f = VA − 0x40000000`.

---

## 0. Result

| Field | Value |
|---|---|
| **Final class** | **TRANSPORT IDENTIFIED (STATIC)** |
| Transport identity | **CONFIRMED (static, instruction-level):** UART channel 0 of the SoC UART-class block based at `0x10000000`; RX data register `+0x91C`, RX-ready status `+0x911` bit 1, 115 200 baud, IRQ `0x23` → ISR `0x40087C8C` → per-channel RX callback `0x40079E30` → ThreadX queue named `"Uart0Rx"` → console getc `0x4007A1F8`/`0x4007A18C` → line reader `0x40009944`. |
| Monitor reachability | **CONFIRMED within the image:** the monitor thread (`"Cmd"`, entry `0x40009C48`) is created by the updater's own startup path (`0x4000125C` → boot selector `0x40001388` → `0x400007F4` → `0x40009CA0`). No in-image flag gates it: the boot attempt `0x400009C4` has a single return (`0x400010E8`) and the creation follows it unconditionally; the gate byte is read only afterwards. (A boot attempt that transfers control into a loaded image does not return, and then the monitor is moot.) Whether **bytes actually arrive** is *not* demonstrated (hardware question). |
| Cold-recovery independence | **NOT ESTABLISHED / DEPENDS ON MISSING EARLIER STAGE.** The input path needs nothing from the installed main application, the filesystem or a predecessor-supplied callback — but it does require the updater itself to be loaded and running, which is outside this slice. No early-boot (pre-RTOS) input path exists. |

The single most important negative: the suspected hook at `[ctx+0x290]` is **never written in this image**. The two setters that write it (`0x40009D44`, `0x40009D5C`) have no callers, no address-of literal, no ADR, and no thumb-bit alias anywhere in the 666 112-byte image; the image's own reset code zeroes the whole BSS containing that field. Input therefore goes through the *default* getc chain, which is the UART path above. A guessed "USB/CDC console" would have been wrong.

---

## 1. Architecture sanity for this module (scoped, not a re-identification)

T-072 established A32 little-endian for the whole image. I re-ran a scoped negative control over the monitor module `[0x40008D00, 0x4000A200)` (`t088_arch.py`, exit 0):

| Hypothesis | direct branches | in-image targets | PC-relative literals → printable string |
|---|---|---|---|
| A32 little-endian | 337 | 326 (96.7 %) | **40** |
| A32 big-endian | 337 | 22 (6.5 %) | 0 |
| T32 little-endian | 812 | 811 (99.9 %)\* | 0 |

\* Thumb's in-image ratio is uninformative (16-bit branches have a ±2 KiB range), so the discriminator is the literal→string count: only LE-A32 resolves 40 pc-relative words to real strings. Additional positive: the reset vector contains `MRC p15,0,r1,c0,c0,5` (`0x40000340`, word `0xEE101FB0`) = **MPIDR** (not MIDR), and the RTOS banner at `0x400A23FC` reads *"Copyright (c) 1996-2015 Express Logic Inc. \* ThreadX Cortex-A7/GNU Version G5.7.5.2 SN: 4142-271-1301 \*"*. The banner is a **DETECTED** string; the CPU-profile inference from it is not used for any claim here.

Branch arithmetic was cross-checked instruction-by-instruction against capstone over the monitor module: 0 mismatches (`t088_tests.py`, assertion "branch decoder agrees with capstone" ).

---

## 2. The command-context object and `[ctx+0x290]`

### 2.1 The object is a static BSS struct at `0x400A29AC`

Every access in the monitor module is `ldr rX,=0x400A29AC ; … [rX,#off]`; the word *at* `0x400A29AC` is `0x00000000` in the image, i.e. the symbol is the struct base, not a pointer to one.

| Offset | Field | Evidence |
|---|---|---|
| `+0x000` | byte, console state mirrored to/from `0x10000A30` | `0x40009074`, `0x40008D38` |
| `+0x004` | command-list head | `0x40009AE4/0x40009AF0`, `0x40009C34/0x40009C3C` |
| `+0x008` | watchdog thread id | `0x400090AC`, `0x400090EC`, `0x40009100` |
| `+0x210` | 128-byte line buffer (`0x400A2BBC`) | `0x40009B38..0x40009B44` (`memset(ctx+0x210,0,0x80)`) |
| **`+0x290`** | **getc hook pointer** | readers only, see 2.2 |
| `+0x294` | line length | `0x40009488`, `0x400094F4`, `0x400099CC` |
| `+0x295` | cursor | `0x40009494`, `0x400099D0` |
| `+0x2AC` | alternate line buffer (`0x400A2C58`) | `0x400099E4` |
| `+0x2B0` | unknown-command fallback handler | written `0x40009C84`, read `0x40009AE4` |

The `+0x210` buffer is exactly `0x80` bytes and ends at `0x400A2C3C = ctx+0x290` — the field adjacency is internally consistent with a single struct.

### 2.2 Readers of `[ctx+0x290]` — confirmed getc semantics

`0x40009944` (line reader, `f=0x9944`):

```
0x40009944  push {r3,r4,r5,lr}
0x40009948  bl   0x4007AAB0          ; default getc, unconditional
0x4000994C  ldr  r3,=0x400A29AC
0x40009950  mov  r4,r0
0x40009954  ldr  r3,[r3,#0x290]      ; hook
0x40009958  cmp  r3,#0
0x4000995C  beq  0x40009968
0x40009960  blx  r3                  ; r4 = hook()  -- overrides the default
0x40009964  mov  r4,r0
0x40009968  cmp  r4,#0
0x4000996C  blt  0x400099DC          ; <0 => EOF => return NULL
0x40009970  ldr  r5,=0x400A29AC
0x40009978  bl   0x4000943C          ; char -> line editor (echo/backspace)
...
0x40009998  bl   0x4007AAB0          ; default getc again inside the loop
0x4000999C  ldr  r3,[r5,#0x290]
0x400099A0  ...
0x400099AC  blx  r3                  ; hook() override
```

Instruction-accurate check: word `0xE5933290` at `0x40009954` decodes (independent field decode, no capstone) to P=1 U=1 B=0 W=0 **L=1 Rn=3 Rt=3 imm=0x290** → `LDR r3,[r3,#0x290]`. The same offset is read by the line editor's echo path (`0x400094D0`: `ldr r3,[r4,#0x290]`; if non-NULL, local echo is suppressed) and by the prompt logic in the command loop (`0x40009B24`).

The hook is therefore "optional console getc override". It is **NULL** in this image (see 2.3), so the reader uses the direct `0x4007AAB0` call.

### 2.3 Writers of `[ctx+0x290]` — all three stores in the image, only one is the command ctx

A full-image scan for `str/strb` with immediate offset `0x290` returns exactly three sites:

| Site | Instruction | Base object | Verdict |
|---|---|---|---|
| `0x40009D4C` | `str r0,[r3,#0x290]` | `r3 = 0x400A29AC` (literal pool `0x40009D58`) | **command ctx setter** — unreachable |
| `0x40009D60` | `str r0,[r3,#0x290]` | `r3 = 0x400A29AC` (literal pool `0x40009D68`) | **command ctx setter** — unreachable |
| `0x4005E930` | `str r1,[r4,#0x290]` | `r4` = return value of `0x4005C530` | **different object — excluded** |

The two setters are complete functions:

```
0x40009D44  ldr r3,=0x400A29AC
0x40009D48  ldr r2,[r3,#0x290]      ; old value
0x40009D4C  str r0,[r3,#0x290]      ; install
0x40009D50  mov r0,r2               ; return old
0x40009D54  bx  lr

0x40009D5C  ldr r3,=0x400A29AC
0x40009D60  str r0,[r3,#0x290]
0x40009D64  bx  lr
```

They are entered neither by fall-through (`0x40009D40` is `ldm sp!,{pc}`; `0x40009D54` is `bx lr`) nor by any reference:

* direct `B`/`BL`/`BLX-imm` callers to either address: **0** (recomputed from raw words, whole image);
* 32-bit literal equal to either address: **0**;
* thumb-bit aliases (`|1`): **0**;
* `ADR`-style `ADD/SUB Rd,pc,#imm` producing either address: **0**.

**Scoped negative:** this rules out direct/relative/table references *in this image*. It does not rule out another image built from the same `cmd_parse.c` calling them, nor a computed jump into them. Both are irrelevant here because nothing in *this* image ever writes the field, and:

### 2.4 The field is zeroed by the image's own reset path

At `0x40000438` the reset code clears BSS before registering application init:

```
0x40000438  push {r4,lr}
0x4000043C  ldr  r3,=0x10015000
0x40000440  ldr  r1,=0x400CB980      ; end of BSS
0x40000444  ldrb r4,[r3,#0x872]      ; core/affinity info
0x40000448  ldr  r3,=0x400A2980      ; start of BSS
0x4000044C  and  r4,r4,#0x1f
0x40000458  mov  r0,#0
0x4000045C  b    0x40000464
0x40000460  str  r0,[r3],#4          ; zero
0x40000464  cmp  r3,r1
0x40000468  blo  0x40000460
0x40000478  bl   0x4008200C
...
0x40000434  b    0x400013CC          ; register the application init entry
```

Cleared range: **[0x400A2980, 0x400CB980)**. This contains `ctx+0x290 = 0x400A2C3C`, the console array `0x400BA67C`, the getc table `0x400BA7CC` and the queue handles. A predecessor may have written RAM, but the image wipes that window itself before any console use.

**Negative control (required by the task):** the `0x4005E930` store is on a *different* struct. Its function starts at `0x4005E070`; `r4` is assigned at `0x4005E0B8` from the return of `0x4005C530` (`bl 0x4005C530` at `0x4005E0B4`), and the surrounding code uses fields `+0x1E5…+0x1FD`, `+0x274`, `+0x28C`, `+0x29D` with the tags `"FormatAllFast"` / `"VerifyParams"` — a storage-format context, not `cmd_parse.c`'s console struct.

---

## 3. The resolved input chain (edge by edge)

Every hop below was recomputed from the raw word; the target column is the mechanical `PC+8+imm` result, not a decompiler label.

| # | Edge | Kind | Raw evidence |
|---|---|---|---|
| E1 | command loop → line reader | **DIRECT** | `0x40009B14 bl 0x40009944`; loop body `0x40009B0C–0x40009B48` re-enters after dispatch |
| E2 | line reader → default getc | **DIRECT** | `0x40009948 bl 0x4007AAB0`, `0x40009998 bl 0x4007AAB0` |
| E3 | line reader → ctx hook | **SKIPPED (NULL)** | `0x40009954`/`0x4000999C` read `[0x400A29AC+0x290]`; no writer (§2.3/2.4) |
| E4 | `0x4007AAB0` → getc function pointer | **INDIRECT TARGET RESOLVED** | `ldr r3,=0x400BA7CC` (`0x4007AAB4`); decrement counter `[+0]`; `ldr r3,[r3,#4]`; `cmp/beq`; `blx r3` (`0x4007AAD4`) |
| E5 | getc fn ptr value | **DIRECT** | installed by `0x4007AAE8` (`str r0,[r3,#4]`) from `0x4007A05C` with `r0 = 0x4007A1F8` (literal pool `0x4007A088`) |
| E6 | `0x4007A1F8` → per-console override or channel-0 read | **INDIRECT TARGET RESOLVED (zero)** | `ldr r0,[0x400BA67C+0x80]` (`0x4007A200`); zero after BSS clear. Exactly two writers exist: `0x4007A238` (setter, **0** callers) and `0x4007A258` (swap), whose only caller is the fault-monitor entry `0x40009B60` installing the polled getc. Normal path therefore `bl 0x4007A18C` (`0x4007A214`) |
| E7 | `0x4007A18C` → ThreadX queue receive | **DIRECT** | `r6 = 0x400BA67C + 0x24*ch`; `ldr r0,[r6,#0x10]` (handle), `ldr r2,[r6,#0xC]` (timeout), `bl 0x400826BC` (`0x4007A1AC`) |
| E8 | console queue handle | **DATA FLOW** | created at `0x4007A00C bl 0x400825A0`, stored at `0x4007A024 str r0,[…,#0x10]` |
| E9 | queue name / geometry | **DIRECT** | `r0 = [0x4008EA24 + (ch<<2) + 0xC]` = `0x4009BEB0` `"Uart0Rx"`; `r1 = 1` (message size); `r2 = 0x40` (depth, from `0x40079FE0`) |
| E10 | startup → `uartInit` | **DIRECT** | `0x40001274 bl 0x40079F18` with `r0=0` (`0x40001264`), `r1=0x1C200` (`0x4000139C` = 115 200), `r2=0`, `r3=0` (`0x40001268`) |
| E11 | `uartInit` → driver init | **INDIRECT TARGET RESOLVED (zero)** | `ldr r2,[0x400BA67C + 4*ch + 0x70]` (`0x4007A020`); zero at first call → `bl 0x40087D6C` (`0x4007A034`) |
| E12 | driver init → IRQ install | **DIRECT** | `0x40087DB4 mov r0,#0x23`; `0x40087DBC bl 0x4007F288`; handler literal `0x40087E20 = 0x40087C8C` |
| E13 | ISR → per-channel RX callback | **INDIRECT TARGET RESOLVED** | `0x40087CA8 ldr r3,[r6,#0x1C]`; `0x40087CB0 blx r3`; `[ctx+0x1C]` set to `0x40079E30` at `0x40079F50` |
| E14 | ISR reads the hardware byte | **DIRECT** | `0x40087CA4 ldrb r1,[r4,#0x91C]`, guarded by `[r4,#0x911] & 2` (`0x40087CDC/0x40087CE0`); `r4 = [ctx+0x20] = 0x10000000` (`0x40087DF0`, `0x40087DD4`) |
| E15 | RX callback → queue send | **DIRECT** | `0x40079E54 ldr r0,[r0,#0x10]`; `0x40079E58 bl 0x400826B4` with `r1 = &ch`, `r2 = 0` |

Instruction-accurate spot checks (independent field decodes, `t088_tests.py`):

* `0x40009D4C` `0xE5830290` = STR, P=1 U=1 B=0 W=0 **L=0 Rn=3 Rt=0 imm=0x290**.
* `0x40087CA4` `0xE5D4191C` = LDRB, P=1 U=1 **B=1** W=0 L=1 **Rn=4 Rt=1 imm=0x91C**.

Queue-object identity: `0x40082660` and `0x400826BC` both reject a null handle and check the control-block ID word **`0x51554555`**, which is the documented ThreadX `TX_QUEUE_ID`; the thread-create wrapper `0x400824B8` checks **`0x54485244`** (`TX_THREAD_ID`). Combined with the Express Logic banner string, "ThreadX queue" is a supported identification, not an assumption. (Direction is established by data flow, not by API naming: the ISR-side call passes a byte *into* the queue and discards a return; the getc-side call passes an out-buffer and returns the received byte.)

---

## 4. Entry preconditions — full chain from UPD reset

```
reset 0x40000000
 └ 0x40000340  MPIDR read, per-mode stacks, MMU/cache setup, 0x400006F4, 0x40000724
   └ 0x40000434  b 0x400013CC
      └ 0x400013CC  board init (0x40081D44, 0x40066AD0, 0x40066F00, 0x40066724,
                    0x4007F3C4); 0x400013F0  r0 = 0x4000125C
                    └ 0x40082210  store init fn, enter kernel (0x4008436C)
                       └ kernel start → startup task 0x4008224C
                          └ receive {fn,arg} from queue 0x400BB820, blx fn
                             └ 0x4000125C  application init
                                ├ 0x4007A840()                 (16-entry channel table at
                                │                               0x400BA740; partly traced)
                                ├ 0x40079F18(0, 0x1C200, 0, 0) (UART0 queue + IRQ 0x23)
                                ├ 0x4007AC44, 0x4007AA54, 0x4007FFE4 (0x4007FFE4 = sysAppInit)
                                ├ DRAM-param check/restore (0x40001298 …)
                                └ tail 0x40001388  boot selector
                                     ├ 0x40068D7C, 0x400401A4, 0x400009C4 (attempt boot;
                                     │   0x400009C4 has exactly one return, 0x400010E8)
                                     └ tail 0x400007F4  ← on that return path
                                        ├ 0x40009CA0  tx_thread_create("Cmd", prio 0xE,
                                        │              entry 0x40009C48, stack 0x1F00)
                                        ├ 0x40010C70(0), 0x4000F1AC, 0x4000F028, 0x40074CB4(1)
                                        └ return
```

Monitor thread entry `0x40009C48`:
```
bl 0x40009C28        ; register array 0x4009D6C0 (help/ver/hwver)
bl 0x40001150        ; banner + register arrays 0x4009D64C, 0x4009D708 (isp/boot), ...
ldr r0,=0x40009058 ; ldr r1,=0x40009B58 ; ldr r2,=0x40008D28
bl 0x4007EC64        ; register {pre-dead hook, dead console, post-dead hook}
bl 0x40009B0C        ; command loop (never returns)
```

What must be true for the monitor to **accept input**:

1. The updater image is executing (earlier-stage question — **UNKNOWN**, outside this slice).
2. The startup task runs `0x4000125C` (in-image, unconditional once the kernel scheduler runs).
3. `uartInit(0, 115200, 0, 0)` succeeds: queue allocation and IRQ registration; `0x4007A00C` return is not checked, but a failure would leave `[ctx+0x10] = 0` and the getc would return errors instead of blocking.
4. The UART block at `0x10000000` is clocked and its RX pin is muxed (hardware; **out of scope**, sibling T-087; **UNKNOWN** here).
5. The scheduler runs the `"Cmd"` thread; `0x40009B0C` then blocks inside `0x400826BC` with timeout `[ctx+0xC] = −1` (wait forever, set at `0x40079F6C`).

**The console gate byte `0x4009D6B0` is `0x01` in the image, but it does not gate input.** It is read *after* thread creation (`0x40009CE4`) and only controls creation of the `"Wdg"` watchdog thread (`0x4000908C`) and the console-state mirror to `0x10000A30` (`0x40009058`, `0x40008D28`). T-072's statement "the monitor is enabled by construction" is right for creation, but the byte is not the input enable.

### Can the monitor be entered from the running updater alone?

**Yes, for the in-image part.** There is no dependency on: the main APP, a mounted filesystem, a predecessor-installed callback, or any USB protocol state. The only external dependencies are (a) the updater executing and (b) UART0 hardware. A second creation site `0x4000103C` exists in the card-boot path, but it is redundant (`0x40009CA0` is reached first from `0x400007F4`).

---

## 5. Distinguishing the monitor from its neighbours

| Mechanism | Entry | Input source | Same as monitor? |
|---|---|---|---|
| **Command monitor** | thread `0x40009C48` ← `0x40009CA0` | UART0 → ISR → queue → getc | — |
| **"DEAD>" fault monitor** | `0x40009B58`, called from fault handler `0x4007EF40` after `"PROGRAM DEAD, press <ENTER>"` | **polled** UART0: `0x40068FF8` tests `[0x10000911] & 2`, `0x40069010` reads `[0x1000091C]`; installed as `[0x400BA67C+0x80]` getc override at `0x40009B60` | Same controller, different acquisition (polled, no queue, no RTOS). It also rewrites the prompt to `"DEAD>"` at `0x4009D6B8`. |
| **`uartfw` command** | command node `"uartfw"` / help *"To save file from uart terminal"* | re-enters `uartInit(0,115200,0, 0x4000B8B4)` at `0x4000DE30`, which **deletes the console queue** (`0x40079FA4`) and installs raw-capture callback `0x4000B8B4` (writes bytes to `[0x400A2C60]` = operator DRAM address) | Same controller, **steals** the console channel while running. Monitor input is not available during `uartfw`. |
| **USB vendor loader personalities** | not traced here (T-081) | USB device stack | **Different mechanism.** No edge exists from any USB code to the console queue handle (`[0x400BA67C+0x10]` is written only at `0x4007A024`/`0x40079FA8`) or to the getc pointer (`[0x400BA7D0]`, written only at `0x4007AAE8`). The only dispatcher re-entry outside the monitor is `0x40009D20` ("execute this string") called from `0x400011F8` (erase helper) — not USB. |
| **APP calibration mode** | — | — | Out of scope; APP slice not used, per instructions. |
| **Peripheral-UART HAL (`0x10004000`)** | `0x40078xxx`, tag `"hal_flash/hal_peripheral_uart.c"` | separate UART-class block, registers `+0x000…+0x7FF` | **Not** on the monitor path: no call edge from the console/monitor functions; the console driver is `0x40087D6C` on `0x10000000`. |

Also noted: `0x4007AAB0`'s secondary counter `[0x400BA7CC]` is incremented only by `0x4007AB00`, which has **no callers**; the counter stays 0 and does not affect input.

---

## 6. Early-boot input availability (before RTOS/tasks)

Static answer: **none.**

* The reset/board code `0x40000340…0x40000434` never touches `0x400BA67C`, `0x400BA7CC`, `0x1000091C` or `0x10000911`.
* BSS (including every console field) is explicitly zeroed at `0x40000460`.
* Console init happens later, inside the startup task, via the `0x400BB820` boot-function queue.
* Before `uartInit`, `printf` would enqueue into a NULL handle — `0x40082614` rejects a null queue (`0x40082618` → `0x40082654: mov r0,#9`, the ThreadX queue-error code), and getc would find `[0x400BA7D0] = 0` and return −1 (`0x4007AADC: mvn r0,#0`).
* The only console-ish work before that point is the boot selector's own `printf`s, which have no input counterpart.

So there is no serial-console branch to hijack before the RTOS is up; any "press a key at boot" behaviour would have to live in an earlier stage that is not in this image.

---

## 7. Alternative interpretations considered

**A1 — `[ctx+0x290]` is installed by another component (USB, service tool, or the APP) so the transport is really something else.** *Why it loses:* the field is in BSS, which this image zeroes itself before any console use; no in-image writer is reachable (0 callers, 0 literal, 0 ADR, 0 thumb alias). Even a non-NULL hook would not remove the UART: the line reader calls the default getc `0x4007AAB0` first and only then the hook, so the default source is always polled at least once per character. Residual risk: a supervisor/debug agent writing the field at runtime. Falsifiable check: read `0x400A2C3C` after the monitor banner appears (hardware, not authorized).

**A2 — `0x4007A1F8`'s `[0x400BA67C+0x80]` override is active.** There are exactly two writers: the ordinary setter `0x4007A238` (inside `0x4007A228`, which has no callers) and the swap helper `0x4007A250`, whose only caller is the DEAD> entry `0x40009B60`. The override is therefore only ever live on the fatal-fault path (`0x40068FF4`), where the console *is* polled UART — that is the fault monitor, not the registered command monitor.

**A3 — the queue could be fed by the inter-processor `sysgMsgSend` queue.** `0x400826B4` has exactly two callers: `0x40079E58` (console RX callback) and `0x40065F20` (tag `"sysgMsgSend"`, different handle). The handle stored at console `+0x10` is written only by `uartInit`.

**A4 — the "Uart0Rx" name is cosmetic and the bytes come from a different peripheral.** Rejected: the ISR that owns the callback reads `[0x1000091C]` from the same base `0x10000000` that `0x40087D6C` programmed (`[ctx+0x20]`), and the same base is used by the polled fallback getc and the TX path (`0x40087CF8` writes `[base+0x918]` after checking `[base+0x911]` bit 5).

---

## 8. Residual UNKNOWNs

1. **Earlier stage:** what loads/launches the updater, and whether that happens on a cold device with broken main firmware. Not in this image.
2. **Hardware availability** of the `0x10000000` UART: clock gate, pin mux, board wiring. Sibling T-087's question; not read here. This affects *operability*, not *identity*.
3. **Actual byte flow** on device — no execution or I/O was performed.
4. **Runtime patching** of `0x400A2C3C` by a debug/supervisor agent — cannot be excluded statically; would not remove the default path (A1).
5. `0x4007F288` installs into an interrupt-controller table at `0x400BB460` and enables via `0x10401000+0x100` (GIC-style enable words). The controller's identity was not investigated; only the handler/IRQ association matters here.

---

## 9. Function index (this trace)

| Address | f | Tentative role | Evidence | Conf | Xrefs |
|---|---|---|---|---|---|
| 0x40000438 | 0x438 | reset BSS clear + init registration | zero-fill loop 0x400A2980–0x400CB980 | HIGH | 1 |
| 0x4000125C | 0x125C | application/board init (startup task body) | calls `0x4007A840`, `uartInit(0,115200)`, DRAM param, boot selector | HIGH | 1 (startup queue) |
| 0x40001388 | 0x1388 | boot selector, tail → monitor creation | `bl 0x400009C4` then `b 0x400007F4` | HIGH | 1 |
| 0x400007F4 | 0x7F4 | create monitor thread + peripheral bring-up | `bl 0x40009CA0` | HIGH | 1 |
| 0x40001150 | 0x1150 | monitor init: banner, register all command arrays | "Press 'Enter' to continue", `bl 0x40009E7C` etc. | HIGH | 1 |
| 0x40009944 | 0x9944 | console line reader | getc hook + line editor | HIGH | 1 |
| 0x40009B0C | 0x9B0C | monitor loop | read / execute / `memset` / prompt | HIGH | 2 |
| 0x40009C48 | 0x9C48 | monitor task entry | registers arrays + dead-console hooks, calls loop | HIGH | 1 |
| 0x40009CA0 | 0x9CA0 | create `"Cmd"` thread | `tx_thread_create` wrapper | HIGH | 2 |
| 0x40009D44 | 0x9D44 | `ctx->getc = x`, returns old | writes `[0x400A29AC+0x290]` | HIGH | **0** |
| 0x40009D5C | 0x9D5C | `ctx->getc = x` | same field | HIGH | **0** |
| 0x40009B58 | 0x9B58 | "DEAD>" fault-monitor entry | sets prompt, installs polled getc, calls loop | HIGH | 1 (hook table) |
| 0x40068FF4 | 0x68FF4 | polled UART getc | reads 0x10000911/0x1000091C | HIGH | 1 |
| 0x40079E30 | 0x79E30 | UART RX callback → console queue | `bl 0x400826B4` | HIGH | 1 ptr |
| 0x40079E70 | 0x79E70 | console putc → queue | `bl 0x40082614` | MED-HIGH | 1 ptr |
| 0x40079F18 | 0x79F18 | `uartInit(ch, baud, …)` | queue create + driver init + default callbacks; tag `"uartInit"` | HIGH | 2 |
| 0x4007A18C | 0x7A18C | console channel getc (queue receive) | `bl 0x400826BC`, timeout −1 | HIGH | 1 |
| 0x4007A1F8 | 0x7A1F8 | console getc front-end | `[0x400BA67C+0x80]` override else channel 0 | HIGH | 1 ptr |
| 0x4007AAB0 | 0x7AAB0 | default getc wrapper | `[0x400BA7D0]` | HIGH | 4 |
| 0x4007AAE8 | 0x7AAE8 | install getc | writes `[0x400BA7D0]` | HIGH | 1 |
| 0x4007EC64 | 0x7EC64 | register fault-console hooks | `{pre-dead, dead-entry, post-dead}` at `0x400BB430` | HIGH | 1 |
| 0x4007ECE8 | 0x7ECE8 | CPU fault handler | `"PROGRAM DEAD, press <ENTER>"` | HIGH | 1 ptr |
| 0x4008224C | 0x8224C | startup-function queue task | `tx_queue_receive` + `blx` | HIGH | 1 ptr |
| 0x400826BC | 0x826BC | ThreadX queue receive | TX_QUEUE_ID `0x51554555` | HIGH | 4 |
| 0x400826B4 | 0x826B4 | ThreadX queue send | same ID | HIGH | 2 |
| 0x400825A0 | 0x825A0 | queue create wrapper | alloc 0x38 + 4·size·depth | HIGH | 2 |
| 0x40087C8C | 0x87C8C | UART0 RX/tx ISR | `[ctx+0x1C]`, `[base+0x91C]` | HIGH | 1 ptr |
| 0x40087D6C | 0x87D6C | UART0 driver init | divisor, IRQ 0x23, base 0x10000000 | HIGH | 1 |
| 0x40087CF8 | 0x87CF8 | UART0 TX byte | `[base+0x918]`, status `+0x911` bit 5 | MED-HIGH | 1 ptr |

---

## 10. Reproduction

```sh
cd scripts/disassembly
python3 t088_tests.py            # 69 assertions + negative controls; exit 0
python3 t088_dis.py 0x40009940 0x40009A00      # line reader
python3 t088_dis.py 0x40009D40 0x40009D70      # ctx-hook setters
python3 t088_dis.py 0x4007AAB0 0x4007AC00      # getc wrappers
python3 t088_dis.py 0x40079F18 0x4007A240      # uartInit
python3 t088_dis.py 0x40087C8C 0x40087E00      # ISR + driver init
python3 t088_dis.py 0x40068FF4 0x40069020      # polled fallback getc
python3 t088_xref.py 0x400A29AC                # ctx literal users
python3 t088_xref.py --off 0x290               # every +0x290 access in the image
python3 t088_callers.py 0x40009D44 0x40009D5C 0x4007AAB0 0x40087C8C
python3 t088_arch.py                           # endianness negative control; exit 0
```

Scripts (new, task-owned): `t088_lib.py`, `t088_dis.py`, `t088_xref.py`, `t088_callers.py`, `t088_strings.py`, `t088_arch.py`, `t088_tests.py`. All read-only, hash-checked at load, deterministic, explicit exit codes.

**Failures/corrections during this task (recorded for honesty):** (1) my first xref scan returned 0 references because capstone's linear sweep stops at the first undecodable word — fixed with `skipdata`; had I trusted it, I would have "proved" that `0x400A29AC` is unreferenced. (2) I initially read `0x40087D6C`'s `str r3,[0x10000832]`/`[0x10000918]` as the `PeriUART` block at `0x10004000`; the `hal_peripheral_uart.c` tag belongs to the *other* controller, and the console controller is the `0x10000000` block. (3) Two assertions in the first test draft compared file offsets with virtual addresses and used a wrong pool address; both were fixed and the final run is 69/69.

---

## 11. Self-check and what T-089 must re-derive

Self-check performed: (1) the three consequential memory words were decoded by an independent field decoder, not just capstone; (2) every branch target used here was recomputed as `PC+8+imm`; (3) the source→queue→ISR direction was established from call-site data flow, not from API names; (4) alternative A1 (external hook installation) is stated with its falsifier; (5) the PASS class is limited to transport *identity* — operability and cold recovery are explicitly graded separately.

T-089 (independent validator) should re-derive, at minimum:

1. `0x40009954` word `0xE5933290` → `LDR r3,[r3,#0x290]`, and that `r3` is `0x400A29AC`.
2. That the only `+0x290` stores are `0x40009D4C`, `0x40009D60`, `0x4005E930`, and that `0x4005E930`'s `r4` comes from `0x4005C530`.
3. That `0x40009D44`/`0x40009D5C` have zero direct/literal/ADR references (state the blind spots: computed jumps, other images).
4. The BSS clear range `[0x400A2980,0x400CB980)` and that it contains `0x400A2C3C` and `0x400BA67C`.
5. `0x4007A00C` → queue create with (`"Uart0Rx"`, 1, 0x40) and the handle stored at console `+0x10`.
6. `0x40087CB0 blx r3` with `r3 = [ctx+0x1C] = 0x40079E30`, and `0x40087CA4` reading `[0x1000091C]`.
7. IRQ `0x23` → `0x40087C8C` (`0x40087DB4`, `0x40087DBC`, literal `0x40087E20`).
8. That the boot selector tail `0x40001398 → 0x400007F4 → 0x40009CA0` is unconditional on the return path of `0x400009C4`, and that `0x4009D6B0` gates the watchdog, not input.

**Single best next experiment (smallest, decisive, still offline):** confirm or refute the only remaining identity-side alternative — that no other in-image table entry reaches the two hook setters — by running a computed-target scan over the full image (all `ldr pc,[…]`/`blx rN` sites that load from data tables whose base is within `[0x400A2000,0x400CB980)`), and cross-check the result with a second disassembler (Ghidra import of the raw slice at 0x40000000) to confirm the `0x40009D44`/`0x40009D5C` reference count. That is bounded, read-only, and would close the last static gap before any hardware question.
