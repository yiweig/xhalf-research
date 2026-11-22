# T-166 — The attach → `usbModeSet(1)` edge is not in the UI/message machine

**Task:** T-166 (`disassembly-analyst`), investigative slot 1 of 2, 2.00 APP slice.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear XHF-13).
Static, read-only, offline. **The UPD slice was not opened.** **Date:** 2026-11-22.
**Status:** investigative, **pending independent validation**; nothing is promoted.
The research lead owns canonical grades and Linear records.

**Question.** T-163 refuted the `clbt`-based "cable alone" hypothesis and left two
message-driven `usbModeSet(1)` candidates. For each: (i) which message id/queue does it
consume, (ii) who posts that message — the USB attach event (`0x1000517A.0`, P) or an
operator/UI action — and (iii) is the site reachable in the **byte==1 mount arm**, the arm
whose services the composed AMPFS route needs?

**Answer (one paragraph).** **PASS-operator-gated, with (iii) a scoped negative.** The
`0x405E2A44` sites are reached only through the UI event dispatcher, and the message that
selects them is the **debug-message envelope `0xF100000F`** on **RTOS message queue 1**
(`0x4006F330` post / `0x4006F34C` receive). The only in-slice producer of that envelope with
an **arbitrary** sub-id is the console command **`dm`** — registry entry #114, `dm 0xC2 <id>
<value>` → `0x405DF684` → post `{0xF100000F, <id>, 0, 0}`; the remaining producers post fixed
informational ids, an internal buffer id, or a debug watchdog. **No P read feeds any producer** (T-160's 16
resolved P sites are all outside these functions). Decisively for (iii): **message queue 1 is
created only on the boot-byte==0 path** — the only `create(id=1)` site is `0x400DFE2C`, whose
only caller is `0x4001CE9C` inside `devInitPrimary`'s `[0x40E4AE5D]==0` branch; the
boot-byte==1 mount arm never creates the queue, and its only added worker (the `IsrCallback`
tick) contains no queue receive and no dispatcher call. So in the mount arm the messages
cannot be delivered at all. The second candidate, `UIMode_UsbMassCreate 0x405C8918`, is
statically unreferenced (no branch, literal, table word, MOVW/MOVT or ADR anywhere in the
slice) and consumes `0xFB000001`, which is posted only by `0x405C87BC` — itself also
unreferenced. **The attach event does not activate the USB stack through either candidate;
the stack still requires an operator/debug command. In the byte==1 arm the message path
cannot work at all (queue 1 does not exist there), so the stack can only come from a direct
debug-command site such as `clbt usb 1 1` (T-163).**

---

## 1. Inputs, address model, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (read only) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (recomputed, matches) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin, A32 B/BL/BLX(imm), LDR-literal, MOVW/MOVT, literal index). Capstone **5.0.7** used only for mnemonics and as a **positive control** for branch targets. REA/Ghidra not used (Ghidra provider unconfigured). |
| Cited contracts | T-163 @ `b279f00` (`clbt` refutation, 59-site `usbModeSet` census), T-160 @ `1d934af` (P semantics, mode census), T-157 @ `5b6a9e8` (boot gate) |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL**; physical load address
UNKNOWN). Container offset `= 0x8FE3D20 + slice_offset`. Every range below is
**end-exclusive** `[start, end)`.

```sh
python3 scripts/disassembly/t166_attach_edge.py   # 42 PASS, 0 FAIL, exit 0 (~1 s)
python3 scripts/disassembly/t166_annotate.py 0x405E2A90 0x405E2E50   # reading aid
```

Both scripts call `xhalf.load_slice("app")` first. They exit **2** on any artifact/hash
failure and **1** on any failed assertion; they write nothing. `t166_annotate.py` is a
reading aid only (no assertion depends on Capstone).

---

## 2. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T166-C0** | Provenance: slice size/SHA-256 verified on every run; 510,336 direct branch words censused; scripts fail closed | **PASS** | DIRECT |
| **T166-C1** | Decoder controls: the known `BL` at `0x404024A4` decodes to `0x405E2A44`; the `BLX(imm)` `H<<1` term is exercised (`0xFB000001` → `+0xE`); Capstone agrees on a deterministic 200-site sample (0 mismatches) | **PASS** | controlled |
| **T166-C2** | `0x405E2A44` has **exactly one** direct `B`/`BL`/`BLX(imm)` caller in the slice: `0x404024A4` | **PASS** | DIRECT + census |
| **T166-C3** | That caller is reached only when the queue message **word0 == `0xF100000F`** (`0x40400F00` loads `0xF1000013`; `-7` → `0xF100000C` early-return, `+3` → **`0xF100000F`** → `0x40402498` → `0x404024A4`) | **PASS** | DIRECT |
| **T166-C4** | The **sub-id is message word1**: the dispatcher saves `arg1` in `r5` (`0x40400D64`), the pump passes `state+4` (= word1) as `arg1` (`0x404025EC`), and the thunk moves `r5` → `r0` at the router call | **PASS** | DATA FLOW |
| **T166-C5** | The queue is **RTOS message queue index 1**: post helper `0x4006F330` sets `r0=1` before `0x4006993C`; receive `0x4006F34C` sets `r0=1` before `0x40069A48`; the handle slot is `0x40E632C4 + 4*1 + 0x4c = 0x40E63314` | **PASS** | DIRECT |
| **T166-C6** | **Message queue 1 is created only on the boot-byte==0 path**: the only `create(id=1)` call is `0x400DFE2C` (`0x40069844`), inside `0x400DFE10`; that initializer's **only** direct caller is `0x4001CE9C`, inside `devInitPrimary`'s `[0x40E4AE5D]==0` branch (`0x4001CDA4 beq 0x4001CDFC`) | **PASS** | DIRECT |
| **T166-C7** | The **boot-byte==1 mount arm does not touch the message machine**: it tail-calls `0x404077A8` (`0x4001CDF8 b 0x404077A8`) to start the `IsrCallback` 100 ms tick; the tick body `[0x40407398,0x404076BC)` has **no** branch to the queue receive, dispatcher, router, post helper or pump, and its **only** `usbModeSet` is `0x404074B8` with `r0=0` (disable) | **PASS** | DIRECT + lexical census |
| **T166-C8** | Router map: sub-id **`0x10E6` → `0x405E2C74`** (disconnect; `usbModeSet(1)` at `0x405E2D94` only when `[0x40F12590+4]==5`); sub-id **`0x10E7` → `0x405E2DAC`** (target-3 registration + `usb_mode_setter(1)` + `USBUVC.BIN` + `sp5kUsbModeSet(0x201,0)` + **`usbModeSet(1)` at `0x405E2E3C`**) | **PASS** | INDIRECT-RESOLVED (branch chain decoded word by word) |
| **T166-C9** | Envelope census: exactly **10** sites load `0xF100000F`. Eight post fixed ids (`0x10E0`, `0x10E5`, `0x10E7`, `0x100F`), one posts an internal buffer id, and the one general producer is the console **`dm`** command: registry #114 `dm`/`Deb_Message`/`0x4067322C`, channel `0xC2` tail-calls `0x405DF684`, which stores `[0x40F12590]=id`, `[+4]=value` and posts `{0xF100000F, id, 0, 0}` at `0x405DF7F8` | **PASS** | DIRECT |
| **T166-C10** | **No P read feeds a poster**: none of T-160's 16 resolved P sites lies in a poster/consumer extent, and a lexical `[Rn,#0x17a]` / absolute-alias scan of those extents is empty (positive control: the getter `0x40056F1C` hits at `0x40056F20`) | **PASS** | scoped negative |
| **T166-C11** | `UIMode_UsbMassCreate 0x405C8918` is **statically unreferenced**: 0 direct callers, 0 aligned words equal to its address (or `+1`), 0 MOVW/MOVT/ADR constructions. It acts only on `0xFB000001`; that id has exactly one poster (`0x405C887C` in `0x405C87BC`), and **that poster is also unreferenced** | **PASS (negative)** | DIRECT + scoped negative |
| **T166-C12** | **Fork, part (ii):** the attach event does **not** post any of these messages. The producers are a console debug command, fixed-id debug posts, and a debug watchdog. | **FAIL (attach hypothesis refuted)** | DIRECT |
| **T166-C13** | **Fork, part (iii):** the `0x405E2A44` sites are **not reachable in the byte==1 mount arm** — the queue they consume is never created there, and the arm's only worker never receives from it. | **PASS (negative)** | DIRECT |
| **T166-C14** | Runtime facts (is a cable actually attached; does a host answer; is a UART console physically usable) | **not claimed** | INCONCLUSIVE by design |

### Fork grades

| Fork | Grade |
|---|---|
| (i) message id / queue per site | **PASS** — `0x405E2A44`: queue 1, word0 `0xF100000F`, sub-id `0x10E6`/`0x10E7`; `0x405C8918`: `0xFB000001`, no consumer chain |
| (ii) who posts it | **PASS-operator-gated** — the console `dm` command (and fixed-id debug posts / watchdog); **not** the attach event |
| (iii) reachable in the byte==1 mount arm | **PASS (negative)** — queue 1 is created only on the byte==0 path; the mount arm's worker never touches the chain |
| **Overall** | **PASS-operator-gated for both candidates.** T-160's "cable alone" story gets **no** second P corroboration and **no** message-machine edge. In the mount arm the stack still needs `clbt usb 1 1` (T-163). |

---

## 3. Part (i): the message/queue decode, site by site

### 3.1 The queue mechanism (shared by both sites)

`0x4006F330` is a 4-word post helper that pins the destination queue to **index 1**:

```
0x4006F330  E92D401F  push {r0,r1,r2,r3,r4,lr}
0x4006F334  E88D000F  stm  sp,{r0,r1,r2,r3}      ; payload = (r0,r1,r2,r3)
0x4006F338  E1A0100D  mov  r1,sp
0x4006F33C  E3A00001  mov  r0,#1                  ; queue id 1
0x4006F340  EBFFE97D  bl   0x4006993C            ; post
```

`0x4006F34C` mirrors it for reception (`mov r0,#1` at `0x4006F35C`, then `0x40069A48`).
`0x4006993C` resolves the handle as `[0x40E632C4 + 4*id + 0x4c]`, i.e. slot
**`0x40E63314`** for id 1 (BSS). A post to a missing queue returns an error and does not
enqueue.

The queue pump `0x40402574` receives one 4-word message and dispatches it:

```
0x40402574  push {r0,r1,r2,r3,r4,lr}        ; preserves its own args across the body
0x40402580..0x40402598  zero 4 words at sp
0x40402598  mov  r0,sp
0x4040259C  bl   0x4006F34C                 ; receive 4 words from queue 1
0x404025A0  ldr  r3,=0x413AB700             ; per-thread state block
0x404025AC  str  r2,[r3,#0x14]              ; word2
0x404025B0  ...
0x404025C0  str  r0,[r3,#8]                 ; word0 (id)
0x404025C8  str  r1,[r3,#4]                 ; word1 (sub-id)
0x404025E4  bl   0x403FFE58(r0,r1,0)        ; pre-dispatch hook
0x404025EC  ldr  r1,[r4,#4]                 ; == word1
0x404025F0  ldr  r2,[r4,#0x14]              ; == word2
0x404025F4  ldr  r3,[r4,#0x18]              ; == word3
0x404025F8  bl   0x40400D50                 ; UI event dispatcher
0x40402604  bl   0x403FFE58(r0,r1,1)        ; post-dispatch hook
```

So the message layout is **`{word0 = id, word1 = sub-id, word2, word3}`**.

The pump's only caller is `0x400DEFD0`, the infinite loop of the function starting at
`0x400DEC84` (`0x400DEFD0 bl 0x40402574; 0x400DEFD4 b 0x400DEFD0`). That function is entered
through the stub `0x40207B60` (`mov r0,#0; mov r1,r0; b 0x400DEC84`), which is called from
`0x400DFDAC` inside the launcher `0x400DFD78`. **I did not resolve the launcher's creator**:
`0x400DFD78` occurs once in the slice, as a data word at `0x400DFE80` next to the string
`"host"` (`0x40B11533`, a task-descriptor layout is *plausible* but unproven), and no code
loads that slot's address. This gap is listed in §6; the arm verdict in §5 does **not** rest
on it (it rests on queue creation).

### 3.2 Site `0x405E2A44`: envelope `0xF100000F`, sub-id selects the arm

**Outer route.** `0x40400D50` saves `arg1` (word1) in `r5` (`0x40400D64`) and compares
`r0` (word0) against a tree of constants. The relevant chain:

```
0x40400F00  ldr  r3,=0xF1000013        ; pool 0x40401D30
0x40400F04  cmp  r0,r3
0x40400F10  sub  r3,r3,#7              ; 0xF100000C -> early return (0x40402570)
0x40400F20  add  r3,r3,#3              ; 0xF100000F
0x40400F24  cmp  r0,r3
0x40400F28  beq  0x40402498            ; <-- the router thunk
0x40402498  mov  r0,#0x20
0x4040249C  bl   0x4000F458            ; boot-step / UI step marker
0x404024A0  mov  r0,r5                 ; sub-id
0x404024A4  bl   0x405E2A44            ; router
```

`0x404024A4` is the router's **only** direct caller in the slice (T166-C2), and the branch
at `0x40400F28` is the only path into it (the `0x10` case at `0x40400DA0` goes elsewhere).

**Sub-id arms.** `0x405E2A44` compares `r6 = r0` against `0x1001..0x100f`,
`0x10e0..0x10ef`, `0x2030..0x203c`, `0x30a0`, `0x40b0`. The two arms that reach
`usbModeSet(1)`:

| sub-id | arm | behaviour |
|---|---|---|
| **`0x10E6`** | `0x405E2A90 movw r3,#0x10e6` → `0x405E2C74` | log `"Dis-connection Start!!"`, sleep 1500 ms, **`usbModeSet(0)`** (`0x405E2C8C`), log `"Dis-connection Done!!"`; then branch on `[0x40F12590+4]`: 1 → `"Go S1_S2"`, 2 → `"Go S2 only"`, 3 → `"Go NORMAL_IQ"`, 4 → `"Go DEFAULT_IQ"` (each only logs the next `dm` recipe), **5 → `"Disconnect UVC..Start MSDC.."`**: `sp5kUsbModeSet(0x100,0x100)`, MSDC for SD/NAND, `usb_mode_setter(2)`, then **`0x405E2D94 bl 0x4038D764` = `usbModeSet(1)`** |
| **`0x10E7`** | `0x405E2B7C cmp r6,#0x10e8` (below) → `0x405E2B90 b 0x405E2DAC` | `0x401836EC` reads the current USB mode; if ≠ `0x11`, disconnect via `0x88`; then **register target 3** (`0x40234A84`), `usb_mode_setter(1)`, load `A:\RO_RES\USBUVC.BIN`, `sp5kUsbModeSet(0x201,0)`, then **`0x405E2E3C bl 0x4038D764` = `usbModeSet(1)`** |

Adjacent arms for context (all in the same function): `0x10E8` → `0x405E2E4C` and `0x10E9` →
`0x405E2EC8` and `0x10EA` → `0x405E2F44` each log a recipe and **re-post `0x10E7`**
(`0x405E2EB4`, `0x405E2F30`, `0x405E2F74`); `0x10E0` → `0x405E2C20` re-posts `0x10E0`.

The strings make the intent explicit — the firmware prints the operator recipe it expects
next:

```
"Go S1_S2"           -> "dm 0xC2 0x10E8 0x0"
"Go S2 only"         -> "dm 0xC2 0x10E9 0x0"
"Go NORMAL_IQ"       -> "dm 0xC2 0x10EA 0x0"
"Go DEFAULT_IQ"      -> "dm 0xC2 0x10EA 0x1"
```

### 3.3 Site `0x405C8918` (`UIMode_UsbMassCreate`): `0xFB000001`, unreachable

```
0x405C8918  push {r4,lr}
0x405C891C  ldr  r1,=0x40BFDC08  "UIMode_UsbMassCreate"
0x405C8924  ldr  r0,=0x40BFDC6C  "\e[32m--Enter Function[%s]\e[m\n"
0x405C892C  cmp  r4,#0xF000000F           ; MSG_KEY_PLAYBACK (key table 0x40E0E324)
0x405C8930  beq  0x405C8A5C               ; -> post {0xF2000080,0,0,0}
0x405C8934  ldr  r3,=0xFB000001
0x405C893C  popne {r4,pc}                 ; any other id: return
```

For `0xFB000001` it calls `0x40123BF8()`: if that returns 0 it logs
`"=== >>> MSG_UI_USB_DETECT_OUT"` and posts `{0xF2000030,0,0,0}`; otherwise it logs
`"MSG_UI_USB_MASS_CREATE:%d gsUI.byUsbMode: %d wgPreUiMode: %d"`, runs `usb_mode_setter(2)`,
`sp5kUsbModeSet(0x300,{0,1,0})`, **`usbModeSet(1)`** (`0x405C89B8`), waits 1000 ms,
**`usbModeSet(1)`** again (`0x405C89F0`), and sets `[0x40E65950+0x101c]=5`,
`[+0x101b]=1`.

**Reachability.** T166-C11: no branch targets it, no aligned word equals `0x405C8918`
(or `+1`), no MOVW/MOVT/ADR builds it, and no LDR-literal pool word equals it — anywhere in
the slice. `0xFB000001` occurs at exactly two aligned words (both inside this function's
own pools, `0x405C88C0` and `0x405C8A7C`). Its only poster is `0x405C887C` in `0x405C87BC`
— a `"=====Current Mode=====>"` logging function that sleeps, posts `0xFB000001`, and
programs `[0x40E65950+0x1008/0x100a]`. **`0x405C87BC` is itself statically unreferenced**
(no caller, no pointer word, no MOVW/MOVT, no ADR).

So the mass-storage UI pair `{poster, handler}` is an isolated island in this build. It is
*not* the attach edge; whether it is dead code or registered by a mechanism outside my scan
is stated as UNKNOWN in §6.

---

## 4. Part (ii): who posts the envelope — complete census

`0xF100000F` is loaded at exactly **10** sites (LDR-literal census; MOVW/MOVT are covered
too and add none). Sites 1–2, 5–7 and 9–10 post **fixed** ids; site 3 takes the id from
RAM; site 8 takes it from a buffer:

| # | post site | sub-id (word1) | producer | trigger |
|---:|---|---|---|---|
| 1 | `0x405224BC` | `0x10E7` | `ClbtDbgMsg_Thread` (`0x4052241C`, started by `0x4051CF40` `"DbgMsg_Thread"`) | event bit 0 of `[0x413D36C4+0x234]` + elapsed > `1000*[+0x248]` → `usbModeSet(0)` then re-post `0x10E7` (a **stalled-transfer watchdog**) |
| 2 | `0x405226A4` | `0x100F` | same thread | event bit `0x40` |
| 3 | **`0x405DF7F8`** | **`[0x40F12590]`** | **`dm` channel `0xC2`** (`0x405DF684`) | **console command `dm 0xC2 <id> <value>`** |
| 4 | `0x405E2C58` | `0x10E0` | router, `0x10E0` arm | message-driven; re-posts `0x10E0` |
| 5 | `0x405E2EBC` | `0x10E7` | router, `0x10E8` arm | message-driven (recipe printed) |
| 6 | `0x405E2F38` | `0x10E7` | router, `0x10E9` arm | message-driven (recipe printed) |
| 7 | `0x405E2F7C` | `0x10E7` | router, `0x10EA` arm | message-driven (recipe printed) |
| 8 | `0x40614048` | `[buffer]` | `"Thread UVC debug message"` (`0x40613F8C`) | UVC debug text assembly |
| 9 | `0x40613EDC` | `0x10E5` | same thread | UVC debug text assembly |
| 10 | `0x40614708` | `0x10E0` | same thread | UVC debug text assembly |

### 4.1 The `dm` chain (the only general producer)

```
console line -> tokenize -> registry walker -> entry #114 {key "dm", display "Deb_Message",
                                                 handler 0x4067322C}
0x4067322C  ldmib r2,{r6,sl}      ; r6 = ctx[1] (op/channel), sl = ctx[2] (index/id)
            ldr  r8,[r2,#0xc]     ; r8 = ctx[3] (value)
            ...
0x40673278  cmp  r6,#0xC2
0x406732EC  b    0x405DF684       ; channel 0xC2 sender (tail call)
0x405DF684  ... store r8 -> [0x40F12590]      (id)
            ... store r7 -> [0x40F12590+4]    (value/state)
0x405DF7F4  ldr  r1,[0x40F12590]  ; sub-id = the operator's id
0x405DF7F8  ldr  r0,=0xF100000F
0x405DF800  bl   0x4006F330       ; post {0xF100000F, id, 0, 0}
```

Its own log line is `"Dm[op:%d, index:%d, value:%d, length:%d]"`, and the sender logs
`"----Ven_MftClbtDbgMsg----"` with `"Index = 0x%X, Value = 0x%X, Length = 0x%X"`. Channels
`0xC0`/`0xC1` go to `0x405DF840`/`0x405DF640` (text-ish debug payloads), `0xC2` is the
structured path above.

So the complete way to activate `0x10E7` (and therefore `usbModeSet(1)`) through the UI
machine is: **`dm 0xC2 0x10E7 0x0`** typed at the serial console — the same class of action
as T-163's `clbt usb 1 1`. The `0x10E6`/MSDC path is **`dm 0xC2 0x10E6 5`**.

### 4.2 Why the attach event cannot be the producer

T-160's 16 resolved P (`0x1000517A.0`) read sites are: the boot gate (`0x4001D140`,
`0x4001D154`), an accessor (`0x4002C84C`), six `hal_usb.c` transfer/attach waits
(`0x4005642C`, `0x40056520`, `0x40056914`, `0x40056C54`, `0x40056DBC`), the getter
(`0x40056F20`), the power/charger debouncer (`0x40122CD8`), the power module
(`0x40123010`), the **key/plug event generator** (`0x40123900`), `0x40123D48`,
`standbyExWakeupSet` (`0x40328E14`/`0x40328E24`) and the standby teardown (`0x40329624`).

* **None** of these lies in any poster or consumer extent (T166-C10).
* The key/plug generator is an **unplug** handler: at `0x40123900` it reads P, and
  `0x40123910 bne` skips when `P != 0`; it then emits keys `0x70`/`0x45`
  (`0x40123170`) — not the debug envelope. T-160 §2.4 reached the same reading.
* The debouncer (`0x40122CD0`) drives a status byte, not a message.
* The `hal_usb.c` sites are transfer wait loops inside the USB driver; they *abort* on
  unplug and do not post to the UI queue.

**Attach → envelope: no edge found.** The productive direction is the reverse: the UI/console
side tells the USB layer to connect/disconnect.

---

## 5. Part (iii): the byte==1 mount arm

### 5.1 Queue 1 exists only on the byte==0 path

`0x400DFE10` is the message-queue initializer:

```
0x400DFE10  push {r4,r5,r6,lr}
0x400DFE1C  ldrh r1,[r6,#2]        ; r6 = 0x40E6BCA4 (queue table)
0x400DFE20  mov  r0,#1
0x400DFE24  bl   0x40069824        ; set queue-1 depth/period
0x400DFE28  mov  r0,#1
0x400DFE2C  bl   0x40069844        ; CREATE QUEUE 1  -> handle slot 0x40E63314
0x400DFE38  ...                    ; seed it with {0x10, 0} via 0x4006993C
```

* The only call site of the queue-create wrapper with the **literal id 1** is `0x400DFE2C`.
  Of the other 20 sites, six pass other literal ids (`0x0e`, `0x18`, `0x19`, `0x1a`, `0x1e`,
  `0x25`) and fourteen compute the id from memory — a runtime-computed id 1 there is a blind
  spot (§6).
* `0x400DFE10` has **exactly one** direct caller: `0x4001CE9C`.
* `0x4001CE9C` is inside **`devInitPrimary`'s `[0x40E4AE5D] == 0` branch**:

```
0x4001CD9C  ldrb r3,[r5,#0xd]      ; r5 = 0x40E4AE50 -> byte[0x40E4AE5D]
0x4001CDA0  cmp  r3,r4             ; r4 = 0
0x4001CDA4  beq  0x4001CDFC        ; byte == 0 -> full app-init branch
...
0x4001CE9C  bl   0x400DFE10        ; (inside the byte==0 branch) create queue 1
```

The complementary (`!= 0`) arm is the **mount arm** (T-160 C13: the same gate path writes
`[0x40E4AE5D] = 1`; this is the arm that runs `__devDiskEnumBoot` and the registry
installer). It never calls `0x400DFE10`.

Consequence: in the byte==1 arm the queue-1 handle slot `0x40E63314` stays 0, so
`0x4006F330` posts **fail** (the post helper returns an error when the handle is 0). A
`dm` command typed there is accepted by the console but its message is dropped.

### 5.2 The mount arm's only added worker does not consume the queue

The mount arm's `devInitPrimary` branch ends:

```
0x4001CDC4  bl 0x4001C918       ; __devDiskEnumBoot (mounts)
0x4001CDC8  bl 0x4067D3D8       ; install debug-command registry (T-163)
0x4001CDCC  bl 0x40043448       ; empty stub (bx lr)
0x4001CDD4  bl 0x4004344C       ; empty stub (bx lr)
0x4001CDD8  bl 0x40124A38       ; power/charger
0x4001CDE0  bl 0x40124B74(0x10)
0x4001CDEC  mov r0,#0x64
0x4001CDF8  b   0x404077A8      ; create IsrCallback thread + 100 ms timer
```

`0x404077A8` creates the `"IsrCallback"` thread (entry `0x404076BC`, thread-create site
`0x40407764`) and registers a 100 ms timer (`0x4006A0E4(0, 0x64, 0x40406C30)`) whose
callback sets event bit `0x100` on `0x413ACA60`. The loop:

```
0x404076CC  ...  bl 0x4006E4A4(event 0x413ACA60, 0x300, 1)   ; wait
0x404076E4  ldrb r3,[0x40E4AE5D]                             ; boot byte
0x404076E8  cmp  r3,#0
0x404076EC  beq  0x404076F8                                   ; byte==0 -> UI tick 0x40406C64
0x404076F0  bl   0x40407398                                   ; byte==1 -> mount-arm tick
```

The mount-arm tick `[0x40407398, 0x404076BC)` has 43 distinct branch targets; **none** is
the queue receive (`0x4006F34C`), the pump (`0x40402574`), the dispatcher (`0x40400D50`),
the router (`0x405E2A44`) or the post helper (`0x4006F330`). Its only `usbModeSet` is
`0x404074B8`, guarded by `cmp r0,r5` with `r5 = 0`, i.e. **`usbModeSet(0)`** when
`byte[0x40E4AE93] == 0` — a disable, not an enable.

### 5.3 Verdict

```
cable at power-on (P == 1)
  => gate conjunction (T-157)                    byte==1 arm
  => mounts + registry + console + IsrCallback tick    [DIRECT]
  => queue 1 created?                            NO - created only on byte==0 [DIRECT]
  => {0xF100000F, 0x10E6/0x10E7} delivered?      NO (post fails; no consumer) [DIRECT]
  => usbModeSet(1) from 0x405E2A44?              NO
  => USB stack live?                             only via a direct debug-command site
                                                 (T-163 names `clbt usb 1 1`)
```

**The UI/message candidate is a byte==0-arm facility.** It cannot be the attach edge for the
mount arm, and a `dm` command issued in the mount arm cannot reach it.

---

## 6. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | `0x405E2A44` has exactly one direct caller (`0x404024A4`) | every aligned word of the slice; B/BL/BLX(imm) with recomputed targets; positive controls + Capstone sample | computed/`bx`/`blx Rn` targets, tail-call tables whose entries are relative offsets, other images |
| N2 | `0x40400D50` routes to `0x40402498` only for word0 `0xF100000F` | the compare chain `0x40400F00..0x40400F34` decoded word by word | a second path into `0x40402498` (none found by branch census; the site is only entered by fall-through/branch from inside the function) |
| N3 | Queue 1 is created only at `0x400DFE2C`, only from `0x4001CE9C` | all 21 call sites of `0x40069844`; literal id-1 check; the initializer's caller set | a runtime-computed id 1 at one of the other 20 create sites; a second queue object aliased into slot `0x40E63314` by DMA/other image |
| N4 | The mount-arm tick does not touch the message chain and only calls `usbModeSet(0)` | `[0x40407398,0x404076BC)`, 43 branch targets; `usbModeSet` census | indirect calls; callbacks invoked by the functions it calls (they are 0x4012xxxx power/charger helpers) |
| N5 | No P read feeds a poster | T-160's 16 resolved sites vs poster extents; plus a lexical `[Rn,#0x17a]`/absolute-alias scan | T-160's base-resolution blind spots (values from `BL` returns, memory loads, other images) |
| N6 | `0x405C8918` and its only message poster `0x405C87BC` are statically unreferenced | aligned words, MOVW/MOVT, ADR, B/BL/BLX(imm) across the whole slice | **runtime-built pointer tables**, relative-offset tables, relocation, other images — this is the largest remaining hole for that candidate |
| N7 | The other 55 `usbModeSet` sites were **not** re-examined | out of this task's bounded scope | an attach-driven `usbModeSet(1)` outside these two candidates is not excluded by T-166 alone (T-163 already scoped this). The census also contains further *debug-command* enable sites (`0x406737AC` mode-4, `0x40684D50` MSDC), so `clbt usb 1 1` is one named route, not provably the only one. |

The queue pump's **caller** is resolved (`0x400DEFD0`), but the **launcher's** creator is not
(`0x400DFD78` is referenced only by one data word at `0x400DFE80`, next to the string
`"host"`; see §3.1). This is the same static-reference gap as N6 and reinforces that the
slice contains entry points my scan cannot see. It does **not** affect C6/C7: those rest on
the *queue* creation (`0x400DFE2C` ← `0x4001CE9C`, both resolved directly) and on the
*mount-arm* worker (`0x404077A8 → 0x40407398`), not on who starts the UI thread.

---

## 7. Alternatives considered

1. **"`0x10E7` is the attach event re-posted by the USB driver."** Refuted. The only
   general producer is the console `dm` command; the fixed-id producers are debug text
   assembly and a stalled-transfer watchdog. No P read lies in any producer.
2. **"The watchdog post at `0x405224BC` is attach-driven."** No: it fires on an *event bit*
   plus an elapsed-time timeout, and it calls `usbModeSet(0)` immediately **before**
   posting `0x10E7` — the shape of a reset/retry after a stalled mass-storage transfer, not
   of an attach notification. (The bit source is set by the mass-storage/monitor code, not
   by P.)
3. **"`UIMode_UsbMassCreate` is the mass-storage UI entry and therefore live."** It is the
   *handler* for `0xFB000001`, but neither the handler nor the id's only poster is
   referenced anywhere in the slice. Either dead code or runtime-registered (`UNKNOWN`); on
   current evidence it cannot be shown to run at all.
4. **"The byte==1 arm still runs the UI, because the `IsrCallback` loop branches on the boot
   byte."** It runs **one** loop, and the byte==1 variant is `0x40407398`, which has no
   queue receive, no dispatcher call and only a disabling `usbModeSet`. The UI event
   dispatcher is not part of the mount arm's running code, and queue 1 does not exist there.
5. **"`dm` is a host command (HCE), not a console command."** The handler is registry
   entry #114 of the same UART-console registry T-163 traced (`0x40E17AC4`, walker
   `0x4067880C`, installed by `0x4067D3D8`). The sender's own log
   `"----Ven_MftClbtDbgMsg----"` ties it to the debug command family. No USB receive path
   in the slice calls `0x405DF684` (its only caller is the `dm` tail call).

---

## 8. Single best next experiment

**Trace whether `usb_platform_init 0x401E024C` can succeed in the byte==1 arm at all.**

Rationale: T-166 closes the last *attach* route through the UI machine, and T-163 closed the
attach route through `clbt`; the operational sequence is now "byte==1 arm + console
`clbt usb 1 1`". The remaining decision-relevant uncertainty for the H12 composed route is
whether the USB device stack's *dependencies* exist when `appInit` never ran. T-160 noted
that USB target 0/1 registration is `appInit`-only (byte==0), while target 3 is re-registered
by the USB-mode entry. If `usb_platform_init` also needs queues, mutexes, tasks or an EP table
created only by `appInit`, then even the operator command cannot bring the stack up in the
mount arm — which would block the composed AMPFS route's USB link and change the H12 plan.

Bounded scope: `usb_platform_init 0x401E024C`'s callees (T-160 §3.5 lists 4 tasks, 4 queues,
an EP table); classify each create/register site's caller as byte==0-only, byte==1-only or
both, using the same queue-create/branch technique as T166-C6. No hardware, no new
permission.

*Cheaper alternative (if the lead prefers to finish the attach question):* classify the 24
`usbModeSet` sites whose backward window sets `r0=1` (T-163's census) and check each for a
P-derived or USB-ISR-derived trigger; that would either find the missing attach edge or close
it completely.

---

## 9. Artifacts and provenance

```sh
python3 scripts/disassembly/t166_attach_edge.py    # 42 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t166_annotate.py 0x405E2A90 0x405E2E50    # reading aid
```

Both scripts re-hash the slice on every run, write nothing, and fail closed (exit 2 on
artifact/hash failure, 1 on any failed assertion).

| Content | VA range (end-exclusive) | Slice offset | Container offset |
|---|---|---|---|
| UI event dispatcher | `[0x40400D50,0x40402570)` | `[0x400D50,0x402570)` | `[0x93E4A70,0x93E6290)` |
| Route branch → thunk | `[0x40400F00,0x40400F30)` | `[0x400F00,0x400F30)` | `[0x93E4C20,0x93E4C50)` |
| Router call thunk | `[0x40402498,0x404024A8)` | `[0x402498,0x4024A8)` | `[0x93E61B8,0x93E61C8)` |
| Queue pump (one message) | `[0x40402574,0x4040260C)` | `[0x402574,0x40260C)` | `[0x93E6294,0x93E632C)` |
| Router (`HCEDebugMsg`) | `[0x405E2A44,0x405E3008)` | `[0x5E2A44,0x5E3008)` | `[0x95C6764,0x95C6D28)` |
| Router `0x10E6` arm | `[0x405E2A90,0x405E2DA0)` | `[0x5E2A90,0x5E2DA0)` | `[0x95C67B0,0x95C6AC0)` |
| Router `0x10E7` arm | `[0x405E2DAC,0x405E2E4C)` | `[0x5E2DAC,0x5E2E4C)` | `[0x95C6ACC,0x95C6B6C)` |
| Post helper | `[0x4006F330,0x4006F348)` | `[0x6F330,0x6F348)` | `[0x9053050,0x9053068)` |
| Receive helper | `[0x4006F34C,0x4006F3B0)` | `[0x6F34C,0x6F3B0)` | `[0x905306C,0x90530D0)` |
| Queue create | `[0x40069844,0x400698F0)` | `[0x69844,0x698F0)` | `[0x904D564,0x904D610)` |
| Queue-1 initializer | `[0x400DFE10,0x400DFE70)` | `[0xDFE10,0xDFE70)` | `[0x90C3B30,0x90C3B90)` |
| `devInitPrimary` | `[0x4001CD00,0x4001CEB8)` | `[0x1CD00,0x1CEB8)` | `[0x9000A20,0x9000BD8)` |
| Mount-arm tick | `[0x40407398,0x404076BC)` | `[0x407398,0x4076BC)` | `[0x93EB0B8,0x93EB3DC)` |
| `IsrCallback` loop | `[0x404076BC,0x40407700)` | `[0x4076BC,0x407700)` | `[0x93EB3DC,0x93EB420)` |
| Mount-arm tick starter | `[0x404077A8,0x404077C8)` | `[0x4077A8,0x4077C8)` | `[0x93EB4C8,0x93EB4E8)` |
| `dm` handler | `[0x4067322C,0x4067336C)` | `[0x67322C,0x67336C)` | `[0x9656F4C,0x965708C)` |
| `dm` C2 sender | `[0x405DF684,0x405DF808)` | `[0x5DF684,0x5DF808)` | `[0x95C33A4,0x95C3528)` |
| `UIMode_UsbMassCreate` | `[0x405C8918,0x405C8A70)` | `[0x5C8918,0x5C8A70)` | `[0x95AC638,0x95AC790)` |
| UIMode sibling poster | `[0x405C87BC,0x405C88A0)` | `[0x5C87BC,0x5C88A0)` | `[0x95AC4DC,0x95AC5C0)` |
| UIMode sibling exit | `[0x405C88C4,0x405C8918)` | `[0x5C88C4,0x5C8918)` | `[0x95AC5E4,0x95AC638)` |
| Command registry | `[0x40E17AC4,0x40E18124)` | `[0xE17AC4,0xE18124)` | `[0x9DFB7E4,0x9DFBE44)` |
| `dm` registry entry #114 | `[0x40E1801C,0x40E18028)` | `[0xE1801C,0xE18028)` | `[0x9DFBD3C,0x9DFBD48)` |

To decode a word independently:
`word = u32le(FPUPDATE[0x8FE3D20 + (VA − 0x40000000)])`.

---

## 10. Explicit non-claims

This report does **not** establish: that any retail device reaches the `cmd>` prompt, that a
UART console is physically usable, that `dm` or `clbt` was ever issued, that `usbModeSet(1)`
succeeds, that the USB stack or EUC handler are live on a device, that `A:`/`B:` mount on
real media, that `UIMode_UsbMassCreate` is dead rather than runtime-registered, or that no
*other* `usbModeSet(1)` site is attach-driven. The UPD slice was not opened. No runtime or
hardware claim is made.

**Validator focus.** (1) Re-derive the queue-1 creation chain: `0x400DFE2C` (create id 1),
`0x400DFE10`'s single caller `0x4001CE9C`, and the `[0x40E4AE5D]==0` polarity at
`0x4001CDA4`. (2) Re-derive the route `0x40400F00 → 0x40400F28 → 0x40402498` and the
`word1 → r5 → r0` flow. (3) Re-check the `dm` chain (`registry #114 → 0x4067322C →
0x406732EC → 0x405DF684 → 0x405DF7F8`) and that channel `0xC2` is the structured path.
(4) Re-run the mount-arm tick branch census and the `usbModeSet(0)` guard at `0x404074B8`.
(5) Confirm the `0x405C8918`/`0x405C87BC` absence by an independent method (e.g. a different
disassembler's reference finder), and state whether a runtime-registration mechanism is
plausible.
