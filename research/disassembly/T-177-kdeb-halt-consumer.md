# T-177 — the `kdeb 2` system-halt config: storage, consumer census and the `GOTO_CMDLINE` behaviour

**Task:** `T-177` (`disassembly-analyst`, Linear `XHF-321`) · **Date:** 2026-11-22 ·
**Charter:** owner blanket offline-analysis permission (2026-11-22, recorded on Linear
`XHF-13`). Offline, read-only static analysis only. No device, USB, network, emulation or
firmware execution. `firmware/` was not modified; nothing was extracted; the **UPD slice
was not opened**; the legacy `fujifilm-firmware-playground` repository was not read; no
Linear or Notion writes. This report is **investigative and not promoted** — the lead
decides grades after independent validation.

**Question.** `kdeb 2` (shell row 80, handler `0x40676710`) calls
`sp5kSystemCfgSet(0x11, 1, 0x3D0900, 0)`; T-159 recorded the call and T-167 left the
**consumer** `INCONCLUSIVE`. Resolve (a) the config storage, (b) the reader census of
cfg `0x11`, (c) what the consumer does for `SP5K_SYS_HALT_GOTO_CMDLINE` (where "cmdline"
goes, and the role of `0x3D0900`), and (d) the reachability per boot arm.

---

## 0. Bottom line and fork grade

**`PASS-consumer-traced`.** The setting is **not dead**, and it is **not** a persistent
store: it reconfigures a *boot-armed software watchdog*. Concretely:

1. **There is no `sp5kSystemCfgGet` in this image, and no store-and-get pair.** The one
   `sp5k_sys_cfg_set.c` function `0x400BBF50` is a **variadic selector dispatcher**: its
   first argument is a *command id*, not an index into a config table (`cmp r3,#0x11;
   beq 0x400BC20C`; `"wrong sel %d"`). No `sys_cfg_get` string and no second function
   exists (**T177-C3**, **T177-C13**).
2. **The cfg-`0x11` handler does not store a (cfg, value, arg1, arg2) tuple.** It
   immediately *acts*: on a non-zero chip revision and `a1 = 1` it calls
   `0x401EF310(2, 0x3D0900)` then `0x401EFD74(0, 0, 0, 0, 0)` (**T177-C6**).
3. **The state it writes is a RAM control block at `0x40D7ABA8`:**
   `{u8 mode; u8 pad[3]; u32 timeout; …}` followed at `+8` by the command prompt
   `"cmd>"` and at `+0x70` by a thread stack size. Its `.data` initialiser is
   `{mode = 1, timeout = 0x003D0900}` — the *same* 4,000,000 the `kdeb 2` call passes
   (**T177-C7**). The `.data` init is direct evidence that `0x11` really is the
   halt-operation config and that the second argument really is a mode value.
4. **The consumer is `0x401EEDF4`** (the body of a worker created by `0x401EF13C`). It
   reads the mode byte and branches:
   * `mode == 1` → program hardware timer 3 with the callback `0x401EEE6C`, which prints
     `!!!!!!!!!!!! SOFTWARE WATCHDOG !!!!!!!!!!!!` and reaches `assert_routine`.
   * `mode == 2` → **enable SoC clock/gate block `0x11`** (`0x4000B644(0x11)`) and
     re-program timer 3 with a **null callback**, then park forever
     (`b 0x401EEE4C`) reloading timer 3's compare register.
   (**T177-C10**, **T177-C11**.)
5. **`GOTO_CMDLINE` does not transfer control to any shell, monitor or bootloader.** No
   branch from the halt consumer's bodies reaches the shell executor, the `Cmd` task, the
   UPD or a monitor. The "command line" in this image is the **`Cmd` task**
   (`0x401EFC38`, module tag `private/cmd_parse.c`) created by `cmdTaskInit`
   `0x401EFC90`; `GOTO_CMDLINE` realises "go to the command line" by **declining the
   watchdog panic and parking**. The intent is graded **PROVISIONAL**; the mechanics are
   **DIRECT** (**T177-C15**).
6. **Boot-reachable on both gate arms.** `cmdTaskInit` is called on both arms of the
   `0x40E38074` boot-mode selector (T-157 validated) and, when the mode byte is non-zero
   — which the `.data` default is — it **arms the consumer at boot** with
   `[0x40D7ABA8+4]` (**T177-C14**). So the default (mode 1, software-watchdog panic) is
   armed on **every** boot; `kdeb 2` *re-arms* it as mode 2.

**Composition relevance: low but non-zero.** `kdeb 2` is not an execution or delivery
primitive. It only changes timeout behaviour: it suppresses the software-watchdog
`assert`/`bkpt` and keeps clock block `0x11` enabled. It creates **no new code path into
attacker bytes**, and it does not touch the EUC lane, the mode-4 USB personality or the
`0x3F000000` stub family. It is therefore **not a composed-relevant primitive** in the
Finding F63 sense; it is a **debug-halt modifier** that could keep a diagnostic console
alive after a hang. One adjacent *lead* (not a claim) is noted in §8.

| Fork | Grade |
|---|---|
| `PASS-consumer-traced` | **PASS** — consumer `0x401EEDF4`; storage `0x40D7ABA8` + `0x100002F0..0x2F3`; behaviour decoded; both boot arms |
| `PASS-no-consumer` | not the case — the consumer is boot-armed |
| `INCONCLUSIVE` | only for the *purpose* of block `0x11` and for the literal meaning of "cmdline" |

---

## 1. Provenance, reproduction, address model

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (context only; not opened) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20,0x9E1C120)` |
| APP size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**, matches the charter) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed**) |
| Tools | Python **3.14.6**; `scripts/analysis/xhalf.py` (hash gate, branch/literal primitives); Capstone **5.0.7** ARM/LE for listing and operand detail. Every asserted word is re-derived independently (`t177_halt_consumer.py`), and the script's own 26-bit branch arithmetic is cross-checked against `xhalf.branch_target` on **510,336** branch sites (0 mismatches). REA/Ghidra not used (Ghidra provider unconfigured; not needed). |
| Reproduction | `python3 scripts/disassembly/t177_halt_consumer.py` → **41 PASS, 0 FAIL, exit 0**; deterministic (two consecutive runs byte-identical). Fails closed (exit 2) on slice size/hash mismatch before decoding a word. |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL-strong**; physical load
address UNKNOWN). Every range in this report is **end-exclusive**. Absolute container
offset = `0x8FE3D20 + slice_offset`. All VAs are image-local under this mapping.

**Key ranges (end-exclusive).**

| Object | VA | slice offset | container |
|---|---|---|---|
| cfg dispatcher `sp5kSystemCfgSet` | `[0x400BBF50,0x400BC458)` | `[0xBBF50,0xBC458)` | `[0x909FC70,0x90A0178)` |
| cfg `0x11` handler | `[0x400BC20C,0x400BC320)` | `[0xBC20C,0xBC320)` | `[0x909FF2C,0x90A0040)` |
| handler jump table (5 words) | `[0x400BC2A8,0x400BC2BC)` | `[0xBC2A8,0xBC2BC)` | `[0x909FFC8,0x909FFDC)` |
| halt-state control block | `[0x40D7ABA8,0x40D7AC1C)` | `[0xD7ABA8,0xD7AC1C)` | `[0x9D5E8C8,0x9D5E93C)` |
| prompt `"cmd>"` at `+8` | `[0x40D7ABB0,0x40D7ABB6)` | `[0xD7ABB0,0xD7ABB6)` | `[0x9D5E8D0,0x9D5E8D6)` |
| `cmdTaskInit` | `[0x401EFC90,0x401EFD34)` | `[0x1EFC90,0x1EFD34)` | `[0x91D39B0,0x91D3A54)` |
| halt worker `0x401EEDF4` | `[0x401EEDF4,0x401EEE64)` | `[0x1EEDF4,0x1EEE64)` | `[0x91D2B14,0x91D2B84)` |
| secondary-core entry reader | `[0x40000F3C,0x40000F78)` | `[0xF3C,0xF78)` | `[0x8FE4C5C,0x8FE4C98)` |
| 16-slot timer table | `[0x40E49024,0x40E490A4)` | `[0xE49024,0xE490A4)` | `[0x9E2CD44,0x9E2CDC4)` |

**Caveat on the dispatcher extent.** Ghidra records `FUN_400bbf50` as having **two address
ranges**; the index reports only the range containing the entry, `[0x400BBF50,0x400BC2A8)`.
The handler bodies (including the cfg-`0x11` body) live in the *second* range, which is
why the index under-reports this function's callees (`0x401EFD74` appears with 0 callers
in the index but has a real `BL` at `0x400BC31C`). This report uses whole-slice branch
scans, not the index, for every census.

---

## 2. Method

1. **Re-derive the call site** from raw words: `r0=0x11`, `r1=1`, `r2=0x3D0900`,
   `r3=0` at `0x406768B8/BC`; the literal pool word at `0x40676920` is `0x003D0900`.
2. **Decode the dispatcher's vararg ABI from its prologue**, not from assumption: after
   `push {r0-r3}` (16 B) and `push {r0-r8,sb,sl,lr}` (48 B), the saved `r0` sits at
   `sp+0x30` and `va_start` is `sp+0x34` (the saved `r1`). The dispatcher therefore reads
   **`r0 = cfg id`** and treats **`r1..` as the vararg list**.
3. **Trace the cfg-`0x11` body instruction by instruction**, including the chip-revision
   branch, the six vararg loads and the two jump tables.
4. **Census over the whole slice**, never from a site list:
   * all `B/BL/BLX(imm)` sites to `0x400BBF50` (178), each with the nearest writer of `r0`
     recovered by a bounded backwards slice;
   * all `LDR`-literal pool words equal to `0x40D7ABA8` (10), each classified by the
     access word it feeds;
   * a block-scoped base-register constant-propagation scan for `0x100002F0..0x2F3`
     (and the `0x10000A30/A34` neighbours).
5. **Grade links** and state blind spots; action-only readings (purpose, intent) are
   marked PROVISIONAL.

---

## 3. (a) Where the tuple is stored — **T177-C3, C5, C6, C7**

**There is no tuple store and no getter.** `sp5kSystemCfgSet` (`0x400BBF50`) switches on
its first argument:

| word | meaning |
|---|---|
| `0x400BBF50 E92D000F` | `push {r0,r1,r2,r3}` (vararg save area) |
| `0x400BBF54 E92D47FF` | `push {r0-r8,sb,sl,lr}` |
| `0x400BBF58 E59D3030` | `ldr r3,[sp,#0x30]` → saved **r0 = cfg id** |
| `0x400BBF5C E28D2034` | `add r2,sp,#0x34` → `va_list` = `&saved r1` |
| `0x400BBFEC E3530011` | `cmp r3,#0x11` |
| `0x400BBFF0 0A000085` | `beq 0x400BC20C` |

Search negatives (whole slice): no `sp5k_sys_cfg_get` / `SystemCfgGet` string; the only
`sys_cfg` string in the image is `"sp5k_sys_cfg_set.c"` at `0x40AEFABB`, referenced only
by `0x400BBF50`; the sibling string `"wrong sel %d"` at `0x40AEFACE` is this function's
default-case error (**T177-C13**). The image does contain *other* `CfgGet` families
(`sp5kModeCfgGet`, `sp5kAudDevCfgGet`, `dvsCfgGetFunc`, `isCfgGetFunc`), so the absence of
a system-cfg getter is specific, not an artefact of a missing string table.

The cfg-`0x11` body (`0x400BC20C`) reads **six** varargs (`a1..a6`), calls the cached
chip-revision reader `0x4000C640`, then:

* **revision == 0**: requires `a1 == 5`, otherwise falls to `"wrong sel"`.
* **revision != 0**: `a1 == 0` → `0x401EF310(1, a2)`; `a1 != 0` → `0x401EF310(2, a2)`,
  then a 5-entry jump table on `a1-2` selects a hardware-watchdog "hop" (0..3).

**Our call (`a1 = 1`) therefore takes the `a1 != 0` path, computes `a1-2 = -1`, misses the
jump table, and executes the default arm: `0x401EFD74(0, 0, 0, 0, 0)`.** Net effect on any
chip revision ≠ 0: store `{mode = 2, timeout = 0x3D0900}` and re-arm; then clear the
watchdog "operation" byte `[0x100002F2] = 0`.

> **Real-arity defect worth recording.** The call passes 4 arguments but the handler reads
> 6; `a4..a6` are read from the caller's outgoing-argument area and are whatever
> `kdeb`'s frame happens to contain. For `a1 = 1` they never reach a store or a branch
> (the default arm zeroes `r1..r3` and `[sp]` at `0x400BC2BC..0x400BC30C`), so the
> *effect* is well-defined despite the read-overrun. `a1 ∈ {2..6}` would consume them.

**The state that is written:**

```
0x40D7ABA8  .data, 0x74+ bytes:
   +0x00  u8   mode          initial 1        (internal halt mode; see §5)
   +0x01  u8[3] pad
   +0x04  u32  timeout       initial 0x003D0900 (4,000,000)
   +0x08  char prompt[]      initial "cmd>"   (printed by 0x401EFB38)
   +0x70  u32  stack size    written by 0x401EFC80, read by 0x401EFCD0
```

The `.data` initialiser `{1, 0x003D0900}` matters: it is the same numeric pair the
`kdeb 2` call passes (`SP5K_SYS_HALT_GOTO_CMDLINE = 1`, `(UINT32)4000000`), which is
independent corroboration that the log string's argument positions map to the real
parameters.

Separately, `0x401EFD74` writes a **4-byte SoC block** `0x100002F0..0x100002F3`:

| byte | value | source |
|---|---|---|
| `0x100002F0` | `(u8) a2` | `strb r1,[r0,#0x2f0]` `0x401EFDD8` |
| `0x100002F1` | `((a3 & 0xF) << 4) \| (a4 & 0xF)` | `orr r2,r3,r2,lsl#4; uxtb; strb` `0x401EFDC4..0x401EFDDC` |
| `0x100002F2` | hop (`0` = clear, `1`/`2`/`3`) | `strb r0,[ip,#0x2f2]` `0x401EFDB0/BC` |
| `0x100002F3` | `a5 & 0xF` (only when hop == 3) | `strb r4,[ip,#0x2f3]` `0x401EFDC0` |

For `kdeb 2` only `[0x100002F2] = 0` is written. `0x401EFD74` is tagged
`"hal_glob/hal_glob_hw_wdg.c"` (pool `0x401EFE00`, line `0x4f`), i.e. the **hardware
watchdog HAL**, not a "halt operation" API by name.

---

## 4. (b) Consumer census — **T177-C8, C9**

### 4.1 Readers of the cfg id `0x11`

Whole-slice branch census to `0x400BBF50`: **178 sites** (the index records 55; its 38.5 %
coverage and the two-range defect explain the gap). Recovering the nearest writer of `r0`
at each site gives:

| selector | sites |
|---|---|
| `0x16` (22) | 122 |
| *computed* | 23 |
| `0x17` (23) | 11 |
| `0x0`, `0x1`, `0x2`, `0x3`, `0x11`, `0x13`, `0x14`, `0x15`, `0x19`, `0x1A`, `0x100` | 1–5 each |
| **`0x11`** | **1** |

**One site in the entire image passes cfg id `0x11`: `0x406768BC`, the `kdeb 2` case.**
There is no other static reader. The 23 computed-selector sites are listed in the script
output; they are the census's blind spot (§8).

### 4.2 Readers of the state at `0x40D7ABA8`

Literal-pool census: exactly **10** sites, *all* inside `[0x401EEDCC,0x401EFD28)` — i.e.
all inside the same `private/cmd_parse.c` halt/watchdog module. Classified by the access
they feed:

| # | site | access | VA | role |
|---:|---|---|---|---|
| 1 | `0x401EEDCC` | `ldrb r3,[r3]` `0x401EEDD0` | mode | read → copy `[0x40FD1210]` byte to `[0x10000A30]` if mode==1 |
| 2 | `0x401EEE04` | `ldrb r3,[r3]` `0x401EEE08` | mode | **read by the consumer** `0x401EEDF4` |
| 3 | `0x401EF108` | `ldrb r3,[r3]` `0x401EF10C` | mode | read (same body shape as #1; a registered handler) |
| 4 | `0x401EF140` | `ldrb r2,[r2]` `0x401EF148` | mode | `0x401EF13C` guard: mode==0 → no arm |
| 5 | `0x401EF314` | `ldrb r6,[r3]` `0x401EF31C` | mode | `0x401EF310`: current-mode check before re-arm |
| 6 | `0x401EF364` | `strb r7,[r3]` / `str r4,[r3,#4]` `0x401EF36C/370` | mode+timeout | **the only writer of the halt fields** |
| 7 | `0x401EFB64` | `strd r2,r3,[r1,#8]` `0x401EFB70` | `+8` | writes the prompt (`"DEAD>"` from `0x40B18810`) |
| 8 | `0x401EFC80` | `str r0,[r3,#0x70]` `0x401EFC84` | `+0x70` | writes the stack size (caller `0x400F8754` passes `0x4000`) |
| 9 | `0x401EFCC8` | `ldr r3,[r4,#0x70]` `0x401EFCD0`, `ldrb r3,[r4]` `0x401EFD10` | `+0x70`, mode | stack size + the boot arm gate |
| 10 | `0x401EFD1C` | `ldr r0,[r3,#4]` `0x401EFD20` | timeout | `cmdTaskInit` arms with this value |

Seven reads, three writes (one site, #9, serves two accesses). **Every reader is in the
module that owns the setting**; there is no cross-subsystem consumer.

**No getter-style reader exists for the cfg id**, because no getter exists at all — the
"reader" is the handler itself. This is the structural reason T-159/T-167 could not find a
consumer by looking for a getter: the tuple is never stored, it is applied.

---

## 5. (c) The `GOTO_CMDLINE` behaviour — **T177-C9, C10, C11**

### 5.1 Link-graded chain (cfg `0x11` → observable behaviour)

| # | Link | Grade | Evidence |
|---|---|---|---|
| L0 | `kdeb 2` → `sp5kSystemCfgSet(0x11,1,0x3D0900,0)` | **DIRECT** | `0x406768AC..0x406768BC`; pool `0x40676920 = 0x003D0900` |
| L1 | cfg `0x11` → handler `0x400BC20C`, six varargs, chip-rev branch | **DIRECT** | `0x400BBFF0`; `0x400BC21C..0x400BC22C`; `0x400BC230` |
| L2 | `a1=1` → `0x401EF310(2,0x3D0900)` | **DIRECT** | `0x400BC28C..0x400BC298` (`r0=2`, `r1=r8=a2`) |
| L3 | `0x401EF310` stops the old slot, stores `{mode=2, timeout=0x3D0900}`, calls `0x401EF13C` | **DIRECT** | `0x401EF31C/330/340/350/358/36C/370/374` |
| L4 | `0x401EF13C` clamps the timeout and creates the worker `0x401EEDF4` | **DIRECT** | `0x401EF16C..0x401EF190`; pools `0x000F423F`, `0x003D0900`, `0x401EEDF4` |
| L5 | `0x401EFD74(0,…)` clears `[0x100002F2]` | **DIRECT** | `0x400BC2BC..0x400BC31C`; `0x401EFD84` |
| L6 | worker reads mode; `mode==2` → `0x4000B644(0x11)`, timer 3 with `cb=0`, park loop | **DIRECT + DATA FLOW** (mode byte → branch → two behaviours) | `0x401EEE04..0x401EEE60` |
| L7 | timer 3 expiry invokes the table callback `blx r3` | **INDIRECT-RESOLVED** (slot 3 → callback word → `blx`) | `0x4000DFD4/DC/E4` (`cb==0` ⇒ returns) |
| L8 | "cmdline" = the already-running `Cmd` task `0x401EFC38`; no control transfer exists | **PROVISIONAL** | same module tag `private/cmd_parse.c`; `cmdTaskInit` creates it; no branch from the halt path reaches it |
| L9 | identity of clock/gate block `0x11` (UART? debug?) | **UNKNOWN** | only site in the image using id `0x11` for this gate; no name table |
| L10 | purpose on hardware (does the console survive?) | **UNKNOWN / runtime** | out of scope (no device) |

### 5.2 What each internal mode does

`0x401EEDF4` (`r4` = timeout argument from `0x401EF13C`):

```
0x401EEDFC  mov  r0,#3       ; stop timer/thread slot 3
0x401EEE00  bl   0x4000E110
0x401EEE04  ldrb r3,[0x40D7ABA8]        ; mode
0x401EEE0C  if mode == 1:  timer3 := (period=r4, flags=0, cb=0x401EEE6C)
0x401EEE2C  if mode == 2:  0x4000B644(0x11)              ; clock/gate block 0x11 ENABLE
0x401EEE34                  timer3 := (period=r4, flags=4, cb=0)   ; null callback
0x401EEE48  loop: delay(r4>>11); 0x4002A274(3, r4); b loop        ; 0x10000A34 := r4
```

* **mode 1 → "software watchdog".** The timer-3 callback `0x401EEE6C` prints
  `"!!!!!!!!!!!! SOFTWARE WATCHDOG !!!!!!!!!!!!"` (`0x40B18828`), logs
  `"private/cmd_parse.c"` line `0xa4`, and calls `assert_routine` `0x40007148`
  (`log → 0x40021A08 → bkpt #0`).
* **mode 2 → "halt / park".** Timer 3 is programmed with a **null callback**, so the
  expiry does nothing; clock/gate block `0x11` is enabled; the worker parks forever,
  re-writing `0x10000A34` (the per-core timer-3 compare register:
  `0x4002A274` computes `0x10000000 + (id<<4) + 0xA04`) between delays.

The two behaviours are the *only* two branch targets in the worker, and `mode 1` is the
`.data` default. So the default boot behaviour is a software watchdog with a 4,000,000-unit
period that panics; `kdeb 2` converts it into a silent park (unit UNKNOWN, §5.3).

### 5.3 The role of `0x3D0900`

`0x3D0900 = 4,000,000`. It is **not an address**: it is passed as the worker's `r0`
argument (`0x401EF368`/`0x401EF374`) and becomes the period of timer 3
(`0x401EEE38`/`0x4000E040`), and the value written to the per-core compare register
(`0x4002A274`). `0x401EF13C` also applies a **floor**: if the requested value is
`<= 0x000F423F` (999,999) it is replaced by `0x003D0900` (`0x401EF16C..0x401EF180`).
So 4,000,000 is both the default and the minimum accepted period.

**Unit is not determined.** The timer service divides by a literal `0x3B9ACA00`
(1,000,000,000) when computing its prescaler (`0x4002A26C`), which suggests a ns-scale
time base (⇒ ≈4 ms) but does not prove it; the clamp narrative reads more naturally as
µs (⇒ 4 s). Recorded as UNKNOWN rather than guessed.

---

## 6. (d) Reachability per boot arm — **T177-C14**

`cmdTaskInit` `0x401EFC90` is the boot-time installer of the shell and it **arms the
consumer**:

```
0x401EFC90  push {r0,r1,r2,r4,r5,lr}
0x401EFC94  ldr  r4,=0x40FD1210          ; cmd_parse context
0x401EFC98  ldr  r3,[r4,#0x2b0]          ; duplicate-instance guard
0x401EFCC8  ldr  r4,=0x40D7ABA8
0x401EFCCC  ldr  r2,=0x401EFC38          ; "Cmd" thread entry
0x401EFCD4  ldr  r0,="Cmd" (0x40B311BA)
0x401EFCE4  bl   0x4000C420              ; thread create
0x401EFD10  ldrb r3,[r4]                 ; mode
0x401EFD18  beq  0x401EFD28              ; mode == 0 -> do not arm
0x401EFD1C  ldr  r3,=0x40D7ABA8
0x401EFD20  ldr  r0,[r3,#4]              ; timeout
0x401EFD24  bl   0x401EF13C              ; ARM
```

Two callers, one per arm of the `0x40E38074` boot-mode selector (T-157, validated):

* **arm `byte != 0`**: `0x40003600 ldrb; 0x40003604 cmp r4,#0; 0x40003608 beq 0x4000361C;
  0x4000360C bl 0x401EFC90`.
* **arm `byte == 0`**: `appInit` `0x400F86F4` → `0x400F8754 bl 0x401EFC80` →
  `0x400F8758 bl 0x401EFC90`.

Therefore, **with the `.data` mode default of 1**, the software-watchdog consumer is
**armed on both boot arms**, i.e. unconditionally, by `cmdTaskInit`. `kdeb 2` does not
*create* reachability; it *reconfigures* an already-armed path from mode 1 to mode 2.

Caveats kept explicit:

* Whether `cmdTaskInit` actually runs before a given halt is a **runtime** fact; T-157
  establishes both arms *call* it. Graded **PASS (arming is DIRECT; the arm membership is
  cited from validated T-157)**.
* `0x401EFD10` reads the **mode byte**, not `[0x40FD1210]`; a non-zero `.data` default is
  what makes the arm unconditional in practice.
* The worker is a *thread*, not an interrupt: `0x401EF13C` allocates a stack
  (`0x4000C378` → `0x4001F908`) and only *then* programs the hardware timer. So the
  timeout is a hardware-timer period measured from worker start, not a sleep.

---

## 7. Function index (tentative)

| VA | size | tentative role | evidence | confidence | static xrefs |
|---|---|---|---|---|---|
| `0x400BBF50` | `0x508` (2 ranges) | `sp5kSystemCfgSet` variadic selector dispatcher | `"sp5k_sys_cfg_set.c"`, `"wrong sel %d"`, `cmp`-chain | DIRECT (identity), PROVISIONAL (name) | 178 branch sites |
| `0x400BC20C` | `0x114` | cfg `0x11` halt-operation handler | 6 varargs, chip-rev branch, jump table | DIRECT | 1 |
| `0x401EF310` | `0x6C` | store `{mode,timeout}` + re-arm | `strb`/`str` to `0x40D7ABA8`; calls `0x401EF13C` | DIRECT | 3 (all in cfg 0x11) |
| `0x401EF13C` | `0x88` | create "Wdg" worker (timeout floor) | `0x4000C378`, pools `0x000F423F`/`0x003D0900` | DIRECT | 2 (`0x401EF374`, `0x401EFD24`) |
| `0x401EEDF4` | `0x70` | **halt consumer** (mode dispatch + park) | branches on `[0x40D7ABA8]`, clock `0x11`, timer 3 | DIRECT (behaviour) | 1 (via pool `0x401EF1D8`) |
| `0x401EEE6C` | `0x34` | software-watchdog panic | `"SOFTWARE WATCHDOG"`, `assert_routine` | DIRECT | 1 (timer cb) |
| `0x401EFD74` | `0x80` | hardware-watchdog byte block `0x100002F0..0x2F3` | `"hal_glob/hal_glob_hw_wdg.c"` | DIRECT | 1 (`0x400BC31C`) |
| `0x401EFC90` | `0xA4` | `cmdTaskInit`: create `Cmd`, arm halt worker | `"Cmd"`, `"cmdTaskInit"`, `0x4000C420`, `0x401EF13C` | DIRECT | 2 (boot arms) |
| `0x401EFC38` | `0x30` | `Cmd` thread body (the "command line") | `"cmd>"` printing loop `0x401EFB1C`; `0x40295888` enable | PROVISIONAL | 0 direct (thread entry) |
| `0x4000DF70` | `0x50` | timer-expiry dispatcher (`blx` the slot callback) | `[table+id*8+4]`; `blx r3` | DIRECT | IRQ 0x30+id |
| `0x4002A200` | `0x6C` | program per-core hardware timer | `+0xA00/+0xA02/+0xA04`, `0x10000810/18` | DIRECT (mechanics) | 1 |
| `0x4000E110` | `0x50` | stop timer slot + free slot | clears table byte, `0x4002A298`, `0x4002A2E8` | DIRECT | 6 |
| `0x4000B644` | `0x88` | clock/gate block enable (refcount) | `"hal_pwr/hal_phase_clk_set.c"` | DIRECT (mechanics) | 3 |
| `0x4000B6D4` | `0x88` | clock/gate block disable (refcount) | same tag | DIRECT (mechanics) | 2 |

---

## 8. Scoped negatives, blind spots, and one adjacent lead

**Negatives (exact scope).**

1. *No `sp5kSystemCfgGet` / `SystemCfgGet` function or string in the APP slice.* Scope:
   the ASCII census (`min_len 4`) over the 14,910,464-byte slice plus `"sys_cfg"` and
   `"CfgGet"` substring searches. Blind spots: runtime-assembled names, other images.
2. *No static call site of `0x400BBF50` other than `0x406768BC` passes `r0 = 0x11`.* Scope:
   the 178 whole-slice `B/BL/BLX(imm)` sites with a bounded (24-instruction) backwards
   slice for the nearest `r0` writer. **Blind spot: 23 sites where `r0` is computed**
   (listed by the script: `0x400DECD4 0x4018579C 0x401F3704 0x401FABB0 0x401FABDC
   0x401FAE34 0x401FAE64 0x401FB088 0x401FB0B4 0x401FB3AC 0x401FB3D8 0x40205160
   0x40206144 0x40206188 0x402A4474 0x402A4498 0x402EF2B4 0x4063FAAC 0x4063FAC0
   0x4064270C 0x40642724 0x40642834 0x40642854`) — a runtime value of `0x11` there is not
   excluded. Also not covered: a `0x400BBF50` address built by `movw/movt`, loaded from a
   table, or reached across images.
3. *No branch from the halt consumer's own bodies (`0x401EEDF4`, `0x401EF13C`,
   `0x401EF310`, `0x401EFD74`) reaches the shell executor `0x401EFACC`, the `Cmd` body
   `0x401EFC38`, the UPD or a monitor.* Scope: direct `B/BL/BLX(imm)` targets of those
   four bodies (their callees are only the timer/clock/delay helpers
   `0x4000E110`/`0x4000E040`/`0x4002A274`/`0x4000C450`/`0x4000B644`/`0x4000C378`/
   `0x4000C464` and the log helpers). For completeness, the executor's 7 call sites are
   `0x401EFB2C 0x401EFD68 0x4031A9B4 0x4031A9C8 0x4031A9E4 0x4031AA24 0x40645970`; two are
   on the separate command-line path (`0x401EFB2C` inside the `cmd>` loop `0x401EFB1C`,
   `0x401EFD68` inside the command-string helper `0x401EFD50`), and neither of those
   functions is called from the halt path. Blind spots: computed `blx`, `mov pc`, table
   dispatch.
4. *No APP reader of the byte block `0x100002F0..0x100002F3`.* Scope: a block-scoped
   const-prop scan plus a direct assertion of the writer body. **Blind spots:**
   base registers carried across conditional branches, register-indexed addressing,
   `ldm/stm`, callee-carried base pointers. The one *word* reader at `0x40000F60` is
   verified separately and reads a **word**, not the bytes.
5. *No literal-pool word equals `0x100002F0`/`F2`.* Scope: `xhalf.literal_refs` (both U
   directions). `movw/movt` and computed addressing are not covered.

**One adjacent lead (not a claim, link UNKNOWN).** `0x401EFD74` composes a 4-byte value at
`0x100002F0..0x100002F3`, while the APP's **secondary cores** load the **word** at
`0x100002F0` and `bx` it:

```
0x40000F3C  mrc  p15,0,r0,c0,c0,5     ; MPIDR
0x40000F40  ands r0,r0,#3
0x40000F44  bne  0x40000F4C           ; secondary core
0x40000F5C  mov  r0,#0x10000000
0x40000F60  ldr  r1,[r0,#0x2f0]       ; poll the WORD
0x40000F68  wfeeq
0x40000F6C  beq  0x40000F60
0x40000F74  bx   r1                  ; jump to it
```

This is the same idiom T-041 recorded in the UPD. Under the VA model the composed bytes
(`hop` in bits 31:24 ∈ {0..3}) cannot form an image address (`0x40…`), so the block is
almost certainly *dual-purpose*: an early-boot secondary-core entry word that the
watchdog HAL later reuses as a byte descriptor. **The interaction is UNKNOWN and out of
scope**; it is recorded so the lead can decide whether a future task should ask "what
writes `[0x100002F0]` as a word before the secondary cores read it?". A second, weaker
lead: `cmdTaskInit` registers three pointers (`0x401EF108`, `0x401EFB48`, `0x401EEDCC`)
at `0x40E37C00` via `0x40001D9C`; T-161's low-VA path copies from that same base. Also
UNKNOWN, also out of scope.

**Alternatives considered.**

* *"`kdeb 2` stores a config that a later getter consumes."* Rejected: the handler has no
  store-then-return path for `a1 = 1`; the state write and the timer re-arm happen
  synchronously inside the same call, and no getter exists (§3).
* *"`SP5K_SYS_HALT_OPERAT_CFG` is not `0x11`; the log string is decorative."* Rejected as
  the best reading: the `.data` default `{1, 0x003D0900}` equals the (arg2, arg3) pair
  passed, which is a low-probability coincidence otherwise. Retained as a residual: the
  log string is the *only* symbol source, so the `0x11 ↔ SP5K_SYS_HALT_OPERAT_CFG`
  mapping is **inferred from argument position**, not from a symbol table.
* *"`GOTO_CMDLINE` branches into the shell."* Rejected: no such branch exists; the shell
  task is separate and already running. The observable difference is *panic vs park*.
* *"Mode 2 enters a bootloader / UPD monitor."* Rejected within the APP: `0x4000B644`
  enables a SoC clock gate and the loop runs in the APP image; the UPD was not opened and
  no APP branch targets it.
* *"The 0x2F0 bytes are a jump target for the secondary cores."* Not supported: the
  composed word cannot be an image address under the VA model, and `kdeb 2` only clears
  `[0x100002F2]`.

**Global blind spots.** Computed/registered call targets; the identity of clock/gate block
`0x11`; the UPD and Linux images; runtime values of the boot-gate inputs, `[0x40FD1210]`,
and the mode byte after boot; whether `0x401EEDF4`'s timer ever fires on retail
(an on-device timing fact).

---

## 9. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T177-C1** | Provenance (slice size/hash, index hash, boundary-exclusive ranges) **and** the script's branch arithmetic agrees with `xhalf.branch_target` on 510,336 sites | **PASS** |
| **T177-C2** | All 170 cited instruction words match at their exact VA | **PASS** |
| **T177-C3** | All 21 cited literal-pool words match | **PASS** |
| **T177-C4** | `kdeb 2` re-derives to `(0x11, 1, 0x3D0900, 0)`; `0x3D0900 = 4,000,000` | **PASS** |
| **T177-C5** | `sp5kSystemCfgSet` is a variadic selector dispatcher: `r0` = cfg id, `r1..` = varargs; cfg `0x11` → `0x400BC20C` | **PASS** |
| **T177-C6** | cfg-`0x11` body reads six varargs; `a1=1` on revision ≠ 0 → `0x401EF310(2,a2)` + default arm `0x401EFD74(0,…)` | **PASS** (DIRECT) |
| **T177-C7** | No persistent store; state is `.data` block `[0x40D7ABA8,0x40D7AC1C)` = `{mode=1, timeout=0x003D0900, "cmd>", stack size@+0x70}` | **PASS** |
| **T177-C8** | State census: exactly 10 literal sites, all in the owning module; 7 reads / 3 writes, each classified | **PASS** |
| **T177-C9** | cfg-id census: exactly one static site passes `0x11` (`0x406768BC`); 23 computed-selector sites are a declared blind spot | **PASS (scoped)** |
| **T177-C10** | Consumer `0x401EEDF4`: `mode==1` → timer-3 callback `0x401EEE6C` (software-watchdog panic); `mode==2` → clock `0x11` enable + null-callback timer + park | **PASS** (mechanics **DIRECT + DATA FLOW**); purpose **PROVISIONAL** |
| **T177-C11** | Timer expiry loads `[table+id*8+4]` and `blx r3`; a null callback returns | **PASS** (**INDIRECT-RESOLVED**) |
| **T177-C12** | `0x401EFD74` writes `0x100002F0..0x2F3` bytewise; the APP's secondary cores read the **word** at `0x100002F0` and `bx` it (MPIDR-gated) | **PASS** (facts); interaction **UNKNOWN** |
| **T177-C13** | No `sp5kSystemCfgGet`/`SystemCfgGet` exists; `sp5k_sys_cfg_set.c` has one referencing function | **PASS** |
| **T177-C14** | `cmdTaskInit` arms the consumer from `[0x40D7ABA8+4]` when mode ≠ 0, and is called on **both** `0x40E38074` arms (arm membership cited from validated T-157) | **PASS** |
| **T177-C15** | `GOTO_CMDLINE` performs **no** control transfer to a shell/monitor/bootloader; "cmdline" is the independent `Cmd` task and the operational meaning is "suppress the watchdog panic and park" | **INCONCLUSIVE** as a literal mapping; **PROVISIONAL** for the indirect reading |
| **T177-C16** | Composition: `kdeb 2` is **not** a composed-relevant primitive; it creates no new path into attacker bytes | **PASS** (scoped negative) |

---

## 10. Reproduction

```sh
python3 scripts/disassembly/t177_halt_consumer.py    # 41 PASS, 0 FAIL, exit 0
```

The script imports `scripts/analysis/xhalf.py`, verifies the slice size + SHA-256 before
reading a byte (exit 2 on mismatch), asserts every cited word and pool word at its exact
VA, and computes every census over the whole slice. Two consecutive runs are
byte-identical.

---

## 11. Single best next experiment

**Decode what the secondary cores are told, i.e. find the word writer(s) of
`[0x100002F0]` exercised before `0x40000F60`.** The APP's secondary cores `bx` a word at
`0x100002F0`; the watchdog HAL writes the same address as four bytes; and `kdeb 2` clears
one of them. The decisive question is whether the *word* is written by another stage
(UPD/ROM/primary core) or by the APP itself, because that decides whether
`0x100002F0..0x100002F3` is one register with two consumers or two unrelated overlays.
Bounded to one 4-byte window plus a whole-slice base-propagation scan (§8 negative 5
already covers the literal case), no hardware.

Second (cheap, if the lead prefers): identify clock/gate block `0x11` from the
`hal_pwr/hal_phase_clk_set.c` callers that pass other ids (`0x4000EA6C`, `0x4000EF70`
pass `6`) — a 2–3 function read that would turn L9 from **UNKNOWN** into a statement
about which peripheral the halt path keeps alive.

---

## 12. Handoff

* **Result and grade:** **`PASS-consumer-traced`.** Consumer `0x401EEDF4`; storage
  `0x40D7ABA8` (`.data`) + `0x100002F0..0x2F3`; `GOTO_CMDLINE` = internal mode 2 = enable
  clock `0x11`, null-callback timer 3, park (`b 0x401EEE4C`); `0x3D0900` is the timer
  period (floor), not an address. Armed at boot on **both** `0x40E38074` arms via
  `cmdTaskInit`. Not composition-relevant.
* **New evidence:** the cfg dispatcher is a selector, not a store/get pair; the halt-state
  `.data` block with a matching initialiser; the 10-site state census; the single `0x11`
  caller; the mode→behaviour decode with the software-watchdog panic callback; the
  timer-expiry `blx` dispatcher; the secondary-core word read of `0x100002F0`;
  the boot-arming edge in `cmdTaskInit`.
* **Remaining uncertainty:** clock/gate block `0x11` identity; the literal meaning of
  "cmdline"; the timer unit; whether the timer fires on retail; whether the 23 computed
  selectors can carry `0x11`; the word writer of `0x100002F0`; the `0x40E37C00` pointer
  table's consumer.
* **Reproducible artifacts:** `scripts/disassembly/t177_halt_consumer.py` (41 checks), this
  report. Commit URL in the handoff message.
* **Failures / corrections (mine, fixed before handoff):** the first script draft asserted
  the `.data` initialiser over 12 bytes (the prompt occupies `+8`) and used `B=0` for a
  byte store; both were wrong and were corrected to the layout and the ARM `strb` mask
  above. Recorded so a validator does not re-derive them as discrepancies.
* **Single best next experiment:** above.
* **Nothing is promoted**; promotion remains with the lead after independent validation.
