# T-385 — the lever's input path, the L2 wire form, and where 0xF0000015 can come from

**Task:** XHF-621 (`T-385`), the follow-up to T-383. **Date:** 2026-12-11.
**Owner:** disassembly-analyst. **Mode:** static, offline, read-only. No camera, no USB,
no payload, no Linear writes.

**Question (falsifiable):** (1) which physical input route carries the film lever, and
which route can produce the review behavior; (2) what message word actually flows into
`FUN_4041AB6C`'s L2 arm; (3) where `0xF0000015` could be produced — is the second core's
code held in the stock images; (4) what triggers the SNAP2 producers; (5) what realistic
resolvers remain.

**Inputs (hash-verified in-script unless noted):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2…d923` |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb06…8976` |
| Linux zImage | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, 2,084,976 B, SHA-256 `877dc1b0…5118` |
| Linux SquashFS | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, 9,497,344 B, SHA-256 `8c8602a0…b113` |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c6629…5d68` |
| Tools | capstone 5.0.7, `xhalf.py`, `locate.py`, `unsquashfs` (list only) |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t385_lever_input.py --check`
→ **70 checks, 0 failure(s)**. All ranges are `[start, end)`, end-exclusive. The script
hash-checks the stock container and all four slices before reading.

**Prior record used:** T-383 (the key decode; validated by T-384), T-342 §2.2 (the Silego
thread), T-376 §2 (the L2 arm), T-018 (CPU1/Linux AMP boot), T-130 (the Linux↔ThreadX
IPC name registry), T-339/XHF-571 (F117 part map).

---

## 1. Result summary

| # | Question | Result | Grade |
|---|---|---|---|
| 1a | **Silego sensor route** | The Silego thread (`0x401F1478`) reads 19 interrupt sources, maps them to keys `(s+9) mod 19`, stores the key at `Q+6`, and posts `0xF40000C4`/`0xF40000C5`. Its production consumers are the **EV/step adjusters** `FUN_4043EA54`/`FUN_4043EDC4` (both log `"*** Full M mode Set EV 0"`) and the `[3,0xF]` range gate. The Silego diagnostic names three lever channels (Film/EV/Aperture), but the production path's output is an EV/step code, **not** L2 or SNAP2. | **CONFIRMED** (consumers); **PROVISIONAL** (physical channel map) |
| 1b | **Dedicated key/button route** | A separate interrupt thread at `0x4015934C` is the **FocusRing** input (`evFocusRing`, `"FocusRing Interrupt"`). It drives a shared key/repeat engine (base `0x40E7ABE0`) that posts configured **press / repeat / release** message ids from struct fields `+0x240`/`+0x238`/`+0x23C` (`bl 0x4006F330` @`0x4012437C`/`0x40124434`/`0x40124478`). The FocusRing's configured pair is `0xF000001A`/`0xF000001B` (init `0x40158E3C`). This is the class a mechanical lever/button would use. | **CONFIRMED** (thread + engine) |
| 1c | **Power-button route** | `FUN_400DF618` is the power-on/power-off handler (`ulPwrOnButton`, `dev_GetPowrOnSrc`, `NeedPwrOff`); it only save/restores `Q[6]` and posts `0xF0000097`. Not a lever route. | **CONFIRMED** |
| 1d | **Linux CPU1 route** | CPU1 runs the AMP Linux image (T-018: `[CPU1]amp_boot_main`). Its rootfs is a connectivity/BT/WiFi companion (`systemipcd`, `lnxipcm`, `AbilityWiFi`, `bsa_server`, `app_manager`, …). The 31-name AMP IPC registry has no UI/key service; no APP relay of a received Linux word to the service-1 UI queue was found. | **CONFIRMED** (inventory); **UNKNOWN** (whether a Linux process injects a UI event) |
| 2 | **L2 wire form** | The wire word is **`0xF0000015` directly**. The service-1 post (`0x4006F330` → `0x4006993C` → `0x4002A3C4`) and receive (`0x4006F34C` → `0x40069A48`) pass four raw words; `FUN_40402614` compares the received first word to the expected id. The arm's `sub r3,#6` at `0x4041ABF4` is **pool sharing** with the adjacent `0xF000001B` arm, not a base. Only one branch in the slice reaches the L2 arm. | **CONFIRMED** |
| 3 | **Producer location** | No producer of `0xF0000015` exists in the APP or UPD (literal, 702-post census, MOVW/MOVT, add/orr, table scans). The **whole 165.8 MB stock container contains it exactly once** — the APP comparator at container `0x095BF8E4` (VA `0x405DBBC4`). The second core's code is F117 part **P6 `linux_raw_image` `[0x082A3D20,0x08FE3D20)`**, held **but compressed** (zImage gzip at `+0x3193`; SquashFS gzip, compression id 1). So the producer is **held-but-compressed** (or in an unheld agent), not plainly unheld. | **CONFIRMED** (census/compression); **UNKNOWN** (producer) |
| 4 | **SNAP2 contrast** | The three `0xF0000001` producers are UI **mode/state** transitions, not key-code reflections: `0x4029B028` fires when `FUN_40203BD8()` returns `2`/`0x1C`/`0x1D` and `[state+2] != 0`; `0x4041E47C` is `FUN_4041AB6C`'s own `0xF0000001` arm re-posting after clearing `Q[0x48]`; `0x4040EE74` fires on `[*(0x40D6541C)+0xE8] == 3` (object `0x40E667A8`). None reads `Q[6]`. The SNAP2 arm logs `UIMode_ViewSnapOneHold` (the view constructor is called elsewhere). | **CONFIRMED** (sampled); **PROVISIONAL** (full trigger set) |
| 5 | **Resolver verdict** | Static is exhausted for the uncompressed code; the next bounded steps are (i) a **decompression scan of P6** (SquashFS file contents / zImage), or (ii) a **UI-queue live capture** (message word at `FUN_4041AB6C` entry) — a new design through the plan-critic. The single biggest ambiguity is whether the film lever is the Silego position channel or a separate switch. | — |

**Headline.** The Silego sensor thread is a **lever-position / EV-step** path, not the
review path. The review messages (`0xF0000015` L2, `0xF0000001` SNAP2) are **not** produced
by any Silego key; SNAP2 is a UI mode transition, and the L2 press word has **no producer
in any held uncompressed image**. A mechanical lever/button would take the dedicated
key-thread class (`0x4015934C` / the `0x40E7ABE0` engine), not the Silego thread. The L2
producer is either in the compressed Linux part P6 or in an unheld agent — or the L2 arm
is simply not exercised in 2.00.

---

## 2. Route (a): the Silego sensor thread — a lever-position / EV-step path

### 2.1 What it reads and posts (T-383 recap, re-verified)

```
0x401F14F4  tst r3,#0x10          ; event flag bit 4
0x401F1568  ldrh r0,[r4,r6]       ; Silego source, r6 = 0x22C
0x401F1570  bl 0x401F1210         ; source -> key (s+9)%19; key in Q[6]
0x401F1580  strb r0,[sl,#0x6C]    ; P+0x6C = 0/1 status (not the key)
0x401F15D4  ldr r0,=0xF40000C4
0x401F15E0  bl 0x4006F330         ; post msg 0xF40000C4, payload 0
...
0x401F1600  tst r3,#4             ; event flag bit 2
0x401F1640  bl 0x401F13B0         ; value -> key (v-1), filtered to {1,4,7,0xA,0xD,0xE}
0x401F16A0  ldr r0,=0xF40000C5
0x401F16AC  bl 0x4006F330         ; post msg 0xF40000C5, payload key
```

### 2.2 Its production consumers are EV/step adjusters

`FUN_4041AB6C`'s `0xF40000C4` arm reads `Q[6]`, range-checks `key ∈ [3,0xF]`
(`0x4041AE54..5C`), and ends at `ldrb r0,[Q,#6]; bl 0x4043EA54`
(`0x4041B0C4/0x4041B0C8`). `FUN_4041F930`'s `0xF40000C4` arm does the same and ends at
`bl 0x4043EDC4` (`0x4041FC34/38`). Both functions load the same string:

```
0x40B9C43B  "*** Full M mode Set EV 0"
  loaded at 0x4043EADC (FUN_4043EA54)
  and     0x4043EE4C (FUN_4043EDC4)
```

`FUN_4043EA54` clamps the key to `[3,0xF]` and calls `FUN_4043E774`; `FUN_4043EDC4` does the
same and calls `FUN_4043EB08` (a 23-entry jump table at `0x4043EB18`, a focal/step delta per
key). The `0xF40000C5` arm stores the payload key at `Q[0x33]` (`0x4041B18C`), which the UI
compares with `0xD` and uses in the `"Video +- 2EV"` branch.

**So the Silego thread's production output is an EV/step code.** Whether a given Silego
source is the film lever, the EV lever, or the aperture lever is a device property
(T-342 §2.4). The diagnostic functions name all three:

```
FUN_401F03A4  "Film Lever Data check"
0x40523A4C/60/74  "Film Lever rsl: %d" / "EV Lever rsl: %d" / "APER Lever rsl: %d"
                 (calls FUN_401F03A4 with r0 = 0/1/2)
FUN_406782C8  "## Read SILEGO_APERTURE[0x%x] = 0x%x ##"
```

The diagnostic reads a per-channel saved buffer (`[0x40FD14C4+8]`, 0x20-byte records), i.e.
the Silego chip does sense the three levers. **But the production thread maps every source
into the same EV/step key domain; it does not emit L2 or SNAP2.**

### 2.3 Can a Silego key produce the review view? No direct path found

`SnapOneHold_Create` (`0x404A04F8`, the review view constructor) has four `BL` call sites:

| site | containing function | gate |
|---|---|---|
| `0x404183B8` | `FUN_404183xx` | mode byte / `[state+0x5D]`/`[state+0x48]` |
| `0x4041899C` | `FUN_404189xx` | mode / state |
| `0x40421D14` | `FUN_40421250` | UI view module |
| `0x404BBF78` | `FUN_404BB734` | `[state] == 2` |

None is inside `FUN_4041AB6C`'s `0xF40000C4`/`0xF40000C5` arms. The `Q[6]` reader in
`FUN_404BB734` (`0x404BBA08`) feeds `FUN_4043EA54` (the EV adjuster), and the SnapOneHold
call later in that large function is gated on a mode byte, not on the key. **The Silego key
does not directly create the review view.** Whether a mode-specific handler reads a
particular lever key and *then* transitions to a view is not established; the direct
`Q[6] → review` edge is absent.

**Grade:** the Silego thread's consumer chain is **CONFIRMED**; "the Silego thread is the
lever-position/EV path, not the review path" is **CONFIRMED for the direct edges** and
**PROVISIONAL** for the physical channel identification.

---

## 3. Route (b): the dedicated input threads — the FocusRing/key-engine class

### 3.1 The FocusRing interrupt thread

`FUN_4015934C` is a thread entry (no direct callers) with a wait loop:

```
0x4015934C  push {r0,r1,r2,r3,r4,r5,r6,lr}
0x4015937C  bl 0x4006E4A4          ; wait event flags
0x4015938C  bl 0x40158F98          ; event get
0x40159390  bl 0x401591F0          ; key process
0x40159394  ldr r0,=0x40E7ABE0     ; key-engine base
0x40159398  bl 0x401241C0          ; queue scan / advance
0x401593A0  bl 0x40124330          ; post press/repeat/release
```

Its strings (loaded at `0x40158FFC`) are:

```
0x40B05FEC  "evFocusRing"
0x40B05FF8  "FocusRing Interrupt"
0x40B05F7A  "FocusRing_InterruptThreadDeinit"
```

The thread reads `[0x10009000+0x3C]` and `[0x10004000+0x40]` (`FUN_401591F0`), builds a
2-bit state, and drives the key engine. This is the **focus ring** (lens focus ring) input,
a GPIO/interrupt control — exactly the class a mechanical lever/button would use.

### 3.2 The shared key/repeat engine

The engine base is `0x40E7ABE0`. `FUN_401241C0` and `FUN_40124330` are generic over the
base pointer (`r0`), so other input threads can have their own instance. `FUN_40124330`
posts:

| field | meaning | site |
|---|---|---|
| `[base+0x240]` | current press message id | `ldr r0,[r4,#0x240]` @`0x40124374`; `bl 0x4006F330` @`0x4012437C` |
| `[base+0x238]` | repeat / long-press id | `ldr r0,[r4,#0x238]` @`0x401243EC`; `bl 0x4006F330` @`0x40124434` |
| `[base+0x23C]` | release id | `ldr r0,[r4,#0x23C]` @`0x4012446C`; `bl 0x4006F330` @`0x40124478` |
| `[base+0x230]`/`[base+0x234]` | the press/release pair (mode-dependent) | read @`0x40124204`/`0x40124238`, `0x401243E8..` |

The FocusRing init `FUN_40158E3C` configures the pair from two constants:

```
0x40158E94  ldr r0,=0xF000001A
0x40158EA8  ldr r1,=0xF000001B
0x40158EBC  str r1,[r3,#0x234]
0x40158EC8  str ip,[r3,#0x230]      ; ip = 0xF000001A or 0xF000001B, mode-dependent
0x40158EC4  add r0,r0,#0x20         ; 0xF000003A / 0xF000003B (long-press pair)
0x40158EE0  str ip,[r3,#0x238]
0x40158EE4  str r1,[r3,#0x23C]
```

So the FocusRing's press/release pair is **`0xF000001A` / `0xF000001B`** — the `L2_RELEASE`
arm and the `0xF000001B` arm. The engine is real, generic, and configured from constants.

**Implication.** The L2 family is *adjacent* to the FocusRing family in the same key
namespace, but the FocusRing config does not include `0xF0000015`. If another input thread
(the ordinary button matrix) uses the same engine with its own instance, its press id would
be configured in *its* init — and `0xF0000015` is never stored as a key/event configuration
value anywhere in the APP (its only occurrence is the comparator literal; §5).
So either that thread uses a different mechanism, or the L2 press is not a key-engine event.

### 3.3 The power-button route

`FUN_400DF618` has the power strings:

```
"* psFBtInfo->ulPwrOnButton: 0x%X"
"* psFBtInfo->ulPwrOnButton: 0x%X dev_GetPowrOnSrc():0x%X"
"** NeedPwrOff: 0x%X, wPwrOnBattLevel: 0x%X"
"#E#%s_S2_KEY#N#sec%u"
```

It reads/writes `Q[6]` only as a save/restore around `FUN_400DE390`
(`ldrb r6,[Q,#6]` @`0x400DF9FC`; `strb r6,[Q,#6]` @`0x400DFA0C`) and posts `0xF0000097`.
It is the power-button/power-state handler, not a lever route.

---

## 4. Route (c): the second core — held but compressed

### 4.1 CPU1 is Linux

T-018 (CONFIRMED) establishes an AMP split: CPU0 runs ThreadX (the APP), CPU1 runs Linux.
`0x4000148C` is `[CPU1]amp_boot_main`; it builds ATAGs and enters the kernel. The Linux
image is the F117 part **P6 `linux_raw_image` `[0x082A3D20,0x08FE3D20)`** (T-339/XHF-571),
which contains `firstburn` + zImage `[0x082C3D20,0x084C0D90)` + SquashFS
`[0x086C3D20,0x08FD2820)`.

### 4.2 The Linux rootfs inventory

`unsquashfs -l` (listing only; no extraction) gives 858 entries. The binaries are a
connectivity/BT/WiFi companion, not a camera UI:

```
usr/bin/systemipcd, lnxipcm, test_liblnxipc
usr/sbin/ampfsd, ampmount, AbilityWiFi, algd, bsa_server, dnsmasq, wpa_supplicant
usr/bin/app_manager, app_ble, app_dg, app_hh, app_ab_profile, app_ab_profile
etc/init.d/{ampfsd,ampmount,boot,gpio_export.sh,led,network,...}
```

The kernel-side AMP IPC name registry (T-130) has 31 names:

```
inquiry, demo1, demo2, frame_send, nand, ampfs, nand, upgrade, power_I2L, power_L2I,
boot_trace, stream, video0-3, alsa, ampgpio, tul0_T/L … tul5_T/L, end
```

There is **no `ui`/`key`/`input` service** in that registry. The APP has the corresponding
IPC server (`FUN_40007FC4` "power_I2L", `FUN_40008A08` "power_L2I", `FUN_4002306C`
"inquiry", etc.), but none of the 14 dynamic service-1 posts (r0 loaded from memory) is in
the `0x4000xxxx` IPC module. **No APP relay of a received Linux word to the service-1 UI
queue was found in the scanned classes.**

**Grade:** the Linux part is a companion OS, and a direct Linux→UI queue relay is not
evidenced. A Linux process could still send a payload that some other handler relays; that
is UNKNOWN, not excluded.

---

## 5. The L2 producer is absent from the held uncompressed code

### 5.1 The wire word is `0xF0000015` (Q2)

The service-1 mechanism passes four raw words:

```
post:    0x4006F330  push {r0,r1,r2,r3,r4,lr}; stm sp,{r0,r1,r2,r3};
                    mov r1,sp; mov r0,#1; bl 0x4006993C
        0x4006993C  sends the 4-word block to the service-1 queue (0x4002A3C4)
receive: 0x4006F34C  mov r0,#1; mov r1,sp; bl 0x40069A48 (4 output words)
        0x40402614  ldr r6,[sp]; cmp r6,r7   ; received word vs expected id
```

The L2 dispatcher compares `r0` to `0xF0000015`:

```
0x4041ABE4  ldr r3,=0xF000001B
0x4041ABF4  sub r3,r3,#6        ; 0xF0000015
0x4041ABF8  cmp r0,r3
0x4041ABFC  beq 0x4041C8CC      ; L2 arm
0x4041AC00  add r3,r3,#5        ; 0xF000001A (L2 release)
```

A whole-slice branch scan finds **exactly one** branch to `0x4041C8CC`: the `beq` at
`0x4041ABFC`. So the arm is reachable only by a message word equal to `0xF0000015`, and the
rest of the 4-word block is free-form payload (not consulted by the arm's entry).

**The `sub #6` is not a base transformation**: the pool word `0x4041BB28 = 0xF000001B`
serves the adjacent `0xF000001B` arm and the compiler derives `0xF0000015` by subtracting 6.
The wire word is the compared value, `0xF0000015`.

### 5.2 No producer in the APP or UPD

T-383/T-384's census stands: 702 `bl 0x4006F330` sites, 632 resolved first arguments, zero
carrying `0xF0000015`; one literal reference (`0x405DB698`, a comparator); no MOVW/MOVT pair
builds it; no `add/sub/orr` from a `0xF00000xx` constant produces it. This task adds a
whole-container census:

| Part | `0xF0000015` occurrences |
|---|---|
| **P7 APP** | **1** — container `0x095BF8E4` (VA `0x405DBBC4`), the comparator pool |
| P1 UPD | 0 |
| P6 Linux (compressed) | 0 (raw bytes) |
| P4/P5 volumes, P2/P3/P8/P9/P10 | 0 |

So the **entire 165,795,434-byte stock image contains the word once**, and that one is a
consumer-side comparator.

### 5.3 Is the second core's code held?

**Yes, as P6 — but compressed.** The zImage has a gzip stream at `+0x3193`
(`1F 8B 08`); the SquashFS superblock has magic `hsqs` and **compression id 1 (gzip)** at
superblock `+0x14` (block size 131,072). Both are inside P6. A raw scan of the extracted
slices finds zero `0xF0000015` — expected for gzip.

So the precise statement is: **the producer is not in the held uncompressed code; the
second core's code is held but compressed.** It is *not* correct to say "the producer's
bytes are unheld" unless the producer is in an unheld agent (ROM, another chip, or a
runtime-generated value).

### 5.4 What that leaves

| Candidate producer | Status |
|---|---|
| APP / UPD | **excluded** by the census (§5.2) |
| Compressed Linux kernel/userspace (P6) | **possible**, not scanned (gzip) |
| Unheld agent (ROM / another chip / runtime value) | **possible**, UNKNOWN |
| The L2 arm is dead in 2.00 | **possible** — the word is only consumed |

---

## 6. SNAP2 contrast (Q4)

The `0xF0000001` producers are **UI mode/state** transitions:

| site | containing function | condition |
|---|---|---|
| `0x4029B028` | `FUN_4029AFB8` (called from `FUN_404DB31C`) | `FUN_40203BD8()` returns `2`/`0x1C`/`0x1D` and `[state+2] != 0`; posts `0xF0000002` then `0xF0000001`; a counter at `[state+0xF]` caps it at 8 |
| `0x4041E47C` | `FUN_4041AB6C` (its own `0xF0000001` arm `0x4041E440`) | `Q[0x48] != 0` → clears it and re-posts `0xF0000002`, `0xF0000001` |
| `0x4040EE74` | `FUN_404DB31C` (the big UI function) | `[*(0x40D6541C)+0xE8] == 3` (object `0x40E667A8`); posts `0xF0000001` |

None reads `Q[6]`; none is a key-code reflection. The SNAP2 arm (`0x40420460`) logs
`">>>> SNAP2 S"` / `"UIMode_ViewSnapOneHold"`; it is the arm associated with the
SnapOneHold state, but its four `SnapOneHold_Create` call sites are elsewhere (§2.3), so the
arm logs the state rather than constructing it directly.
**SNAP2 is a UI state transition, not a physical-key message.**

The same is true of the L2 press: no key value reaches it. The *physical* trigger of either
arm is therefore a mode/state-machine question, not a key-byte question.

---

## 7. Resolver verdict (Q5)

**Static (uncompressed) is exhausted for the L2 producer.** The remaining static work is
bounded but low-yield:

1. **Full dataflow over the UI module `0x4040xxxx`** (the `FUN_404DB31C`/`FUN_40400D50`
   cluster) to see whether any `FUN_4041AB6C(0xF0000015, …)` call is computed from a state
   variable. Bounded to the module; the value is absent, so this is a check on the *call*,
   not on a literal. Expected yield: low.
2. **The film-lever switch path**: search the remaining input threads for a lever-named
   event (the FocusRing thread pattern) and check whether any posts `0xF0000015` from a
   configured instance. Bounded to the `0x40159xxx`/`0x40124xxx` input cluster.

**Cross-component (only if the producer is in P6).** Decompress the SquashFS file contents
and/or the zImage and scan for `0xF0000015` and for a producer that posts it. This is a new
task with a materialisation/decompression approval question; the *listing* already shows a
connectivity companion, not a camera UI, which lowers the prior. The zImage is a 2 MB gzip
kernel; the SquashFS is 9.5 MB gzip. Bounded decompression is feasible but needs the owner's
approval under the extraction rules.

**Live (class only).** A UI-queue capture — instrument the service-1 queue receive
(`0x4006F34C` return block) or the `FUN_4041AB6C` entry, and record the first word while the
owner presses the lever. This is the direct discriminator (`0xF0000015` vs
`0xF0000001` vs another word). It is a **new design**: instrument, moment, read set, and
fail-closed plan all through the plan-critic before the owner sees it. Do not design it
fully here.

**Single biggest ambiguity.** Whether the physical film lever is the Silego position channel
(the diagnostic names a "Film Lever" channel) or a separate switch in the FocusRing/key-engine
class. That decides whether route (a) is even the lever's route. Coupled to it: where
`0xF0000015` is produced. Until one of those is resolved, the L2-vs-SNAP2 identity cannot be
settled from held static evidence.

---

## 8. Negative searches, limits and blind spots

- **Producer census.** Scopes: APP whole slice; UPD whole slice; stock container whole file;
  literal refs, 702-post census, MOVW/MOVT, add/orr, branch-target scan. Blind spots: a
  producer in the compressed P6, an unheld agent, an indirect call (`BLX Rn`) or a computed
  value from a source not covered by the add/orr scan. "No producer in the held uncompressed
  code" is not "never posted".
- **`Q[6]` readers.** T-383's list (21 sites) is the basis; this task sampled the
  `FUN_404BB734` reader and the review call sites. Deeper mode-conditioned edges are not
  excluded.
- **Physical channel map.** The Silego source→lever map remains a device property (T-342
  §2.4). The diagnostic names Film/EV/APER channels, but the production key domain is
  shared.
- **Linux relay.** The 14 dynamic service-1 posts were inspected by module; the IPC server
  (`0x4000xxxx`) is not among them. A relay through a pointer table or an indirect call is
  not excluded.
- **SNAP2 trigger set.** Three producers sampled; the full set of `0xF0000001` posts (17 per
  T-384) was not re-traced line by line.

---

## 9. Self-check

1. **Bytes/operands/ranges.** Every cited word is asserted by
   `scripts/disassembly/t385_lever_input.py --check` (70/70). The container and all four
   slices are hash-checked before reading. Ranges are `[start,end)`.
2. **Branch targets.** The single branch to the L2 arm was recomputed by a whole-slice
   `B`/`BL` scan; the wire word is the compared value `0xF0000015`; the receive path's
   `cmp r6,r7` is the direct comparison.
3. **Value flow.** The key engine's post fields are `[base+0x240]`/`[base+0x238]`/
   `[base+0x23C]`, read from the struct; the FocusRing init's `0xF000001A`/`0xF000001B`
   stores are explicit. The Silego consumer's `Q[6] → FUN_4043EA54` flow is T-383's,
   re-asserted.
4. **Alternative interpretation.** The strongest alternative is that the film lever's
   review is a mode-conditioned edge inside `FUN_404BB734` (a `Q[6]` reader that also calls
   `SnapOneHold_Create`); the call site is gated on a mode byte, not the key, and is stated
   as a limit, not ruled out.
5. **Label fit.** The Silego consumer chain and the key-engine mechanism are CONFIRMED; the
   producer's absence is CONFIRMED for the held uncompressed code and UNKNOWN beyond; the
   physical lever route is PROVISIONAL.

---

## 10. Handoff

**Report:** `research/disassembly/T-385-lever-input-trace.md`.
**Script:** `scripts/disassembly/t385_lever_input.py` (`--check`, 70 checks, 0 failures).
**Commit:** (recorded by the lead after commit.)

**Headline:**
- The Silego sensor thread is a **lever-position/EV-step** path: its messages (`0xF40000C4`/
  `0xF40000C5`) feed `Q[6]`/`Q[0x33]` and the EV/step adjusters (`FUN_4043EA54`/
  `FUN_4043EDC4`, `"*** Full M mode Set EV 0"`); it does not reach L2/SNAP2.
- A mechanical lever/button would use the **dedicated key-thread class** (`0x4015934C`
  FocusRing thread + the generic `0x40E7ABE0` key/repeat engine, press/repeat/release fields
  `+0x240`/`+0x238`/`+0x23C`).
- The L2 wire word is **`0xF0000015` directly**; the `sub #6` is pool sharing. Only one
  branch reaches the arm.
- **No producer of `0xF0000015` exists in the held uncompressed code** (APP/UPD); the whole
  stock container contains it once, at the comparator. The second core's Linux code is held
  in **P6 but compressed** (zImage gzip; SquashFS gzip, id 1).
- SNAP2 is a **UI mode/state transition**, not a key-code message.

**Single biggest ambiguity:** whether the film lever is the Silego position channel or a
separate switch; coupled to it, where `0xF0000015` is produced (compressed P6 vs unheld
agent vs dead arm).

**Next smallest experiment:** a bounded decompression scan of P6 for `0xF0000015` (SquashFS
file contents first, then the zImage) — a new task with a decompression approval question.
If that is negative, the live UI-queue capture (first word at the service-1 receive) is the
only remaining discriminator, and it must go through the plan-critic as a new design.
