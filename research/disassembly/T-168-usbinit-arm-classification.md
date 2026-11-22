# T-168 — `usb_platform_init` in the boot-byte==1 mount arm: create-site arm classification

**Task:** T-168 (`disassembly-analyst`), investigative slot 2 of 2, 2.00 APP slice.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear XHF-13).
Static, read-only, offline. **The UPD slice was not opened.** **Date:** 2026-11-22.
**Status:** investigative, **pending independent validation** (set B3); nothing promoted.
The research lead owns canonical grades and Linear records.

**Question (T-166 §8 named follow-up).** Can `usb_platform_init 0x401E024C` — the USB
device stack's platform init (USBCONTROL/USBTARGET/USBMSDC/USBDPC tasks + queues + memory
pools + EP-handler registration) — **succeed at all in the boot-byte==1 mount arm**?
Classify its task/queue/mutex/EP-table create sites and their prerequisites by arm, using
T-166's technique (the queue-1 byte==0-only proof class).

**Answer (one paragraph). PASS-mount-feasible.** All **33** create/init sites in
`usb_platform_init` are cut-points on every entry→exit path: the function has one entry, no
early return, no backward branch, and deleting any one site disconnects the epilogue. The
function creates **4 tasks** (`USBCONTROL`, `USBTARGET`, `USBMSDC`, `USBDPC`), **5 queues**
(`USB-CONTROL-QUE`, `USB-TARGET-QUE`, `USB-MSDC-QUE`, `USB-DPC-QUE`, and `UsbBusEvt`), **2
byte pools** (`memUsbSmallPool`, `memUsbBigPool`), and **15 endpoint-handler registrations**;
it also performs the USB block's MMIO init and one small pool-backed object allocation. **No
semaphore or mutex is created.** Each of those sites needs only one of five primitives —
`malloc 0x40020D28`, thread-TCB init `0x4001F908`, queue create `0x4002A310`, pool create
`0x40070CF8`, EP-table register `0x40008F28` — and **every one of those primitives is
exercised on the byte==1 arm or before the arm split**, or is self-contained: `malloc`,
thread-TCB init and queue create are used by `uartInit` in the **common pre-block**
(`0x400034D0 → 0x4000E2E8 → 0x4000E3DC → 0x4002A310 → 0x40020EC8 → 0x40020D28`) and by
`cmdTaskInit`, which both arms call (`0x4000360C` byte==1, `0x400F8758` in `appInit`
byte==0). Pool create and the EP table need nothing but `malloc` and a BSS table. **There is
no `appInit`-only dependency anywhere in the closure**, so the USB stack's platform init does
not add a mount-arm blocker: the composed AMPFS route's USB link remains gated only by the
operator entry (`clbt usb 1 1`, T-163), not by missing init services. This establishes
*dependency feasibility*, not packet flow: the ISR/DPC producer and targets 0/1 remain
outside this census (§7).

---

## 1. Inputs, tooling, reproduction

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (read only) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)`, 14,910,464 B (`0xE38400`) |
| APP SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed, matches**) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed, matches**); 38.5 % coverage, direct `BL`/`BLX(imm)` edges only — "0 callers" is never proof |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin, A32 branch/literal helpers); Capstone **5.0.7** (listing + operands; every load-bearing target/pool word is recomputed from raw masks, §2.1). REA/Ghidra not used (Ghidra provider unconfigured). |
| Cited, validated contracts | T-160 @ `1d934af` (validated by T-164 @ `8c6f4d4`): `usb_platform_init`'s sole `BL` caller and the mode==1 guard. T-163 @ `b279f00` (validated **SUSTAIN-WITH-NARROWING** by T-167 @ `f1558b7`): `clbt usb 1 1` → target-3 + `usbModeSet(1)`. T-157 (validated by T-164): the byte arms and `cmdTaskInit`'s two callers. T-166 @ `fcd596e` (**validated SUSTAIN by T-170 @ `b7ff9e0`**): queue 1 is byte==0-only, the arm-classification technique, and the naming of **this** trace as the decisive remaining question. T-076 (queue-1 identity / `usb_platform.c`). |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL**; physical load address
UNKNOWN). Container offset `= 0x8FE3D20 + slice_offset`. Every range is **end-exclusive**
`[start, end)`.

```sh
python3 scripts/disassembly/t168_usbinit.py    # 83 PASS, 0 FAIL, exit 0 (~2 s)
```

The script re-hashes the slice on every run, writes nothing, and exits **2** on any
artifact/hash failure, **1** on any failed assertion. It never opens the UPD slice.

---

## 2. Claim table

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T168-C0** | Provenance: slice size/SHA-256 verified on every run; scripts fail closed; tool versions recorded | **PASS** | DIRECT |
| **T168-C1** | Decoder controls: the known `BL` at `0x4038D7CC` decodes to `0x401E024C` (raw + xhalf); the `BLX Rn` mask control is exercised; all **80** LDR-literals in the body agree with `xhalf`; Capstone agrees with the raw branch decoder on all **17** branch words | **PASS** | controlled |
| **T168-C2** | The function body is `[0x401E024C,0x401E0664)` (262 instructions), its literal pool is `[0x401E0664,0x401E0718)`, and `0x401E0718` is the next function (`push {r4,lr}`). There is **no early return** and **no backward branch**; all 262 instructions are CFG-reachable; **deleting any of the 33 create/init sites disconnects entry→exit** (each is a cut-point). The return value is the USBDPC task-create status (`r6`) | **PASS** | DIRECT + CFG |
| **T168-C3** | The body contains **43** call sites: 5 direct `BL`, 38 `BLX Rn`; every `BLX Rn` resolves to a literal-pool constant (register tracker, within-function, call-clobber aware). Target multiset = 9 create/init helpers (**33 sites**) + the logger `0x401BD278` (10 error paths). **No semaphore/mutex create** target is present | **PASS** | DIRECT + INDIRECT-RESOLVED |
| **T168-C4** | Create-site argument table: 4 tasks (names/entries/TCB sizes), 4 USB queues (depth 1, msg 0xC), 2 pools (0x40×0x48 and 0x200×2), `UsbBusEvt` queue (depth 1, msg 0x10), 15 EP registrations (ep, handler), USB MMIO init, one pool-backed object alloc, one internal task signal | **PASS** | DIRECT (pool/imm operands) |
| **T168-C5** | Helper characterisation: `0x401E020C→malloc 0x40020D28`; `0x4001F908`=TCB/thread init (calls stack builder `0x40049DE4`, list insert under `cpsid`); `0x4002A310`=queue create (`malloc` + `0x40041000` object init); `0x40070CF8`=pool create (`malloc` + `0x4008A5A0` in caller memory); `0x40008F28`=EP-table register (CPSR lock `0x4000C30C` + BSS table `0x40E48D5C`); `0x401DF1E8`=create `"UsbBusEvt"` queue; `0x401BD1FC→0x401E09E8`=allocate from the two USB pools; `0x40055D50`=USB MMIO init at `0x10005000`; `0x401E0090`=queue signal | **PASS** | DIRECT |
| **T168-C6** | **Arm evidence for the primitives:** `uartInit` in the **common pre-block** (`0x400034D0`) creates a queue (`0x4000E3DC → 0x4002A310 → 0x40020EC8 → 0x40020D28`) before **both** boot-byte branches (`0x40003570`, `0x40003608`); `cmdTaskInit` is called from **both** arms (`0x4000360C` byte==1; `0x400F8758` in `appInit`, which is the byte==0 branch at `0x40003700`) and reaches thread-create + `malloc` (`0x401EFCE4 → 0x4000C420 → 0x4000C43C → 0x4000C378`; `0x4000C3F8 → 0x4001F908`; `0x4000C3A4 → 0x40020D28`) | **PASS** | DIRECT |
| **T168-C7** | **No `appInit`-only dependency in the create-site closure.** Each site maps onto a primitive that is either (a) used on the byte==1 arm or before the split, or (b) created inside `usb_platform_init` itself in address order. The per-dependency table is §3 | **PASS** | DIRECT + DATA FLOW |
| **T168-C8** | Entry context: `usb_platform_init`'s only `BL` referrer is `0x4038D7CC` in the `mode==1` branch of `0x4038D764`; the branch is taken only when `[0x4138E5C4+4]==0`, the one-shot guard `[0x4138E5C4+5]` is zero in a fresh mount arm, and the guard is set immediately after the init. `usbModeSet(0)` cannot clear the guard unless the stack was enabled | **PASS** | DIRECT |
| **T168-C9** | Whole-slice referrers of `0x401E024C` are exactly two branch words: `0x4038D7CC` (BL) and `0x4038D6CC` (B, a 4-byte thunk with **no** branch/word referrer — dead or runtime-registered, UNKNOWN) | **PASS** | scoped negative |
| **T168-C10** | Runtime facts: whether any create returns NULL on a device; whether the USB ISR/DPC producer is armed in the mount arm; whether target 0/1 handlers exist; whether a cable/host answers | **not claimed** | INCONCLUSIVE by design |

### Fork outcome

| Fork | Result |
|---|---|
| **PASS-mount-feasible** | **YES** — no dependency is `appInit`-only; the create primitives are pre-split/common (malloc, thread init, queue create) or self-contained (pool create, EP table, MMIO) |
| PASS-mount-infeasible | not supported by any site in the census |
| Conditionally reachable | the *function* is operator-gated in the mount arm (T-166/T-163), but that is **entry**, not a dependency; once entered it runs every create site |

---

## 3. Per-dependency arm-classification table (the deliverable)

"Which arm's init path creates it" is split into two questions: who creates the **object**
(always `usb_platform_init` itself for the tasks/queues/pools/EP table) and whether the
**primitive** it needs exists on the arm.

| # | Dependency (helper) | What `usb_platform_init` uses it for | Who else exercises the primitive, and on which arm | Classification | Evidence |
|---:|---|---|---|---|---|
| D1 | `malloc 0x40020D28` (via wrapper `0x401E020C`) | 4 TCB+stack allocations (0x11B4, 0x21B4, 0x21B4, 0x09B4) | **Common pre-block** (before both branches): `uartInit 0x4000E2E8` creates a queue at `0x4000E3DC` → `0x4002A310` → `0x40020EC8` (`B 0x40020D28`) → `0x40020D28`. Also both arms via `cmdTaskInit → 0x4000C378` (`0x4000C3A4`) | **BOTH (pre-split)** | `0x400034D0 EB002B84`; `0x4000E3DC EB006FCB`; `0x4002A34C EBFFDADD`; `0x40020EC8 EAFFFF96`; `0x4000C3A4 EB00525F` |
| D2 | thread TCB init `0x4001F908` + stack build `0x40049DE4` | 4 task creations | **Both arms**: `cmdTaskInit 0x401EFC90` (called at `0x4000360C` byte==1 and `0x400F8758` byte==0) → `0x4000C420` → `0x4000C378` → `0x4001F908`. The same TCB init is used by the `Cmd` task and `BK_JOB` | **BOTH** | `0x4000360C EB07B19F`; `0x400F8758 EB03DD4C`; `0x401EFCE4 EBF871CD`; `0x4000C43C EBFFFFCD`; `0x4000C3F8 EB004D42`; `0x4001F9CC EB00A904` |
| D3 | queue create `0x4002A310` + object init `0x40041000` | 4 USB queues + `UsbBusEvt` | **Common pre-block**: `uartInit` (`0x4000E3DC`); the UART RX queue is created with depth 1 (valid path `0x4002A334 → 0x4002A340 → BL 0x40020EC8`) | **BOTH (pre-split)** | `0x4000E3DC EB006FCB`; `0x4002A334 0A000001`; `0x4002A34C EBFFDADD`; `0x4002A368 EB005B24` (`→ 0x40041000`) |
| D4 | pool create `0x40070CF8` + block init `0x4008A5A0` | `memUsbSmallPool` (0x40×0x48), `memUsbBigPool` (0x200×2) | **Neither arm creates memory pools before this**; the helper is a generic utility also used by the middleware `icatMemoryPool.cpp` class (direct call site `0x40730804`). It needs only `malloc` + caller-provided memory; block init writes the caller's buffer and its own BSS list under `cpsid` | **SELF-CONTAINED** (no arm dependency) | `0x40070D2C EBFEBFFD`; `0x40070D4C EB006613`; `0x4008A5A0` = caller-memory zero/init + `cpsid` list insert |
| D5 | EP-table register `0x40008F28` + CPSR lock `0x4000C30C` | 15 endpoint handler registrations | No arm initialises the EP table; it is a BSS table (`0x40E48D5C`) written on demand, guarded by a CPSR save/disable/restore. Re-registration is idempotent (existing handler → skip) | **SELF-CONTAINED** | `0x40008F38 EB000CF3`; `0x4000C30C E10F3000`/`0x4000C318 E121F002`; table pool `0x400090BC → 0x40E48D5C` |
| D6 | `UsbBusEvt` queue `0x401DF1E8` | one event queue (handle at `0x40FD0CF0+4`) | same primitive as D3 | **SELF-CONTAINED + D3** | `0x401DF1F0 E59F3018 → 0x4002A310`; `0x401DF204 E5830004` store to `0x40FD0CF4` |
| D7 | USB MMIO init `0x40055D50` (thunk `0x40055DEC`) | registers at `0x10005000` (0x100, 0x139/0x13a, 0x176, 0x300, 0x320) + flag `0x40E4E818` | No software object is required; pure register writes. The mount arm itself writes MMIO at `0x10000040/0x10000060` in its first branch (T-160 §3.1) | **NO SW DEPENDENCY** (hardware readiness is runtime) | `0x40055D50 E59F3088 → 0x40E4E818`; `0x40055D5C E59F3080 → 0x10005000`; `0x40055DEC EAFFFFD7` |
| D8 | object alloc `0x401BD1FC → 0x401E09E8` | one 0xC-byte object | Uses the **two pools created earlier in the same body** (`[0x40FD0D10+0x30]`, `[+0x34]`); ordered after the pool sites | **SELF (ordered)** | `0x401BD204 E59F6038 → 0x401E09E8`; `0x401E09F4 95930030`; `0x401E0A08 E5930034`; pools stored at `0x401E0538`/`0x401E054C` |
| D9 | task signal `0x401E0090` | signal task 0 at the end | Uses the handle block slots `[0x40FD0D10+0x1C+4*id]` created earlier in the same body (queue 0 at `0x401E039C`) | **SELF (ordered)** | `0x401E0654 EBFFFE8D`; table pool `0x401E0124 → 0x40FD0D10` |

**Arm paths that create the objects.** The four tasks, five queues, two pools, EP table and
HW state are all created **by `usb_platform_init` itself**, i.e. at the first successful
`usbModeSet(1)` (T-160 C19). Neither `appInit` nor the byte==1 short path creates any of
them. The byte==0 arm's `appInit` is *not* a prerequisite for any of the nine dependencies.
Because `uartInit` and `cmdTaskInit` both run inside `sysAppInit` before the console can
accept a command, the `malloc`, thread and queue primitives have all been exercised by the
time `clbt usb 1 1` is even possible.

---

## 4. The init body, site by site

### 4.1 Shape (T168-C2)

```
0x401E024C  push {r4,r5,r6,lr}; sub sp,sp,#0x18
  malloc+task USBCONTROL  0x401E0250 movw r0,#0x11b4; 0x401E0258 bl 0x401E020C;
                          0x401E0290..0298 ldr r1,="USBCONTROL"; ldr r2,=0x401E0E6C;
                                             ldr ip,=0x4001F908; 0x401E029C blx ip
  malloc+task USBTARGET   0x401E02BC movw r0,#0x21b4; 0x401E02C0 bl 0x401E020C;
                          0x401E02F8..0300 ldr r1,="USBTARGET"; ldr r2,=0x401BA2B8;
                                              ldr ip,=0x4001F908; 0x401E0304 blx ip
  malloc+task USBMSDC     0x401E0324 movw r0,#0x21b4; 0x401E0328 bl 0x401E020C; ...
  queue USB-CONTROL-QUE   0x401E0398 ldr r3,=0x4002A310; 0x401E039C blx r3
  queue USB-TARGET-QUE    0x401E03DC blx r3
  queue USB-MSDC-QUE      0x401E041C blx r3
  malloc+task USBDPC      0x401E0444 movw r0,#0x09b4; 0x401E044C bl 0x401E020C; ...
  queue USB-DPC-QUE       0x401E04BC blx r3
  pools (0x40x0x48, 0x200x2) 0x401E0524 ldr r5,=0x40070CF8; 0x401E052C/0x401E0544 blx r5
  UsbBusEvt queue         0x401E0574 ldr r3,=0x401DF1E8; 0x401E0578 blx r3
  EP registrations x15    0x401E057C ldr r4,=0x40008F28; 0x401E0588..0x401E0630 blx r4
  USB MMIO init           0x401E0634 ldr r3,=0x40055DEC; 0x401E0638 blx r3
  object alloc            0x401E063C ldr r3,=0x401BD1FC; 0x401E0644 blx r3; strh #0
  signal task 0           0x401E0654 bl 0x401E0090
0x401E0658  mov r0,r6; add sp,#0x18; pop {r4,r5,r6,pc}
0x401E0664..0x401E0718  literal pool (45 words)
```

Each conditional branch in the body is an error-log path (`beq`/`bne` around a logger call)
that **re-merges**; there is no path that skips a create site. The "every create site cuts
every entry→exit path" test removes each site in turn and re-runs reachability to the
epilogue: no site is bypassable.

### 4.2 Complete call census (T168-C3)

| Target | Sites | Role |
|---|---|---|
| `0x401E020C` (→ `0x40020D28`) | `0x401E0258`, `0x401E02C0`, `0x401E0328`, `0x401E044C` | `malloc` wrapper ("Can not alloc mem buf") |
| `0x4001F908` | `0x401E029C`, `0x401E0304`, `0x401E036C`, `0x401E048C` | task/TCB creation (validated `tx_thread_create`-shaped init) |
| `0x4002A310` | `0x401E039C`, `0x401E03DC`, `0x401E041C`, `0x401E04BC` | queue create (USB-CONTROL/TARGET/MSDC/DPC) |
| `0x40070CF8` | `0x401E052C`, `0x401E0544` | memory-pool create (small/big USB pools) |
| `0x401DF1E8` | `0x401E0578` | create `UsbBusEvt` queue (via `0x4002A310`) |
| `0x40008F28` | `0x401E0588` … `0x401E0630` (15) | EP-handler registration |
| `0x40055DEC` | `0x401E0638` | thunk `B 0x40055D50` (USB MMIO init) |
| `0x401BD1FC` | `0x401E0644` | pool-backed 0xC-byte object allocation |
| `0x401E0090` | `0x401E0654` | task signal (queue post) |
| `0x401BD278` | 10 sites (`0x401E02B8`, `0x401E0320`, `0x401E0388`, `0x401E03C0`, `0x401E03FC`, `0x401E043C`, `0x401E04A8`, `0x401E04E0`, `0x401E0518`, `0x401E0570`) | error logger on the failure branches only |

**No semaphore/mutex create call exists in the body.** `usb_platform_init` is a one-shot
bring-up; mutual exclusion is provided by the USB tasks' queues and the RTOS critical
sections, not by a mutex created here.

### 4.3 Create-site arguments (T168-C4)

| Object | Site | Arguments (mechanically resolved) |
|---|---|---|
| `USBCONTROL` task | `0x401E029C` | TCB alloc 0x11B4; name `0x40B17364`; entry `0x401E0E6C`; stack size 0x1000; prio 0x19; `r0` (TCB) is the alloc result (no rewrite between the two calls) |
| `USBTARGET` task | `0x401E0304` | TCB alloc 0x21B4; name `0x40B1738A`; entry `0x401BA2B8`; stack 0x2000; prio 0x1A |
| `USBMSDC` task | `0x401E036C` | TCB alloc 0x21B4; name `0x40B173AE`; entry `0x401BA2F8`; stack 0x2000; prio 0x1B |
| `USBDPC` task | `0x401E048C` | TCB alloc 0x09B4; name `0x40B173F4`; entry `0x401C1AC8`; stack 0x800; prio 0x1B |
| `USB-CONTROL-QUE` | `0x401E039C` | name `0x40B173B6`; depth 1; msg 0xC |
| `USB-TARGET-QUE` | `0x401E03DC` | name `0x40B173D8`; depth 1; msg 0xC |
| `USB-MSDC-QUE` | `0x401E041C` | name `0x40B173E7`; depth 1; msg 0xC |
| `USB-DPC-QUE` | `0x401E04BC` | name `0x40B17412`; depth 1; msg 0xC |
| `memUsbSmallPool` | `0x401E052C` | name `0x40B1744F`; block 0x40; count 0x48 |
| `memUsbBigPool` | `0x401E0544` | name `0x40B1745F`; block 0x200; count 2 |
| `UsbBusEvt` queue | `0x401E0578` | name `0x40B171F2`; depth 1; msg 0x10; handle → `0x40FD0CF4` |
| EP handlers | `0x401E0588`–`0x401E0630` | eps 0x10,0x11,0x12,0x00,0x01,0x02,0x09,0x0A,0x03,0x04,0x0B,0x1A,0x18,0x1D,0x1E → handlers `0x401DF264, 0x401DF368, 0x401DF3C8, 0x401DF3D0, 0x401DF580, 0x401DF6D0, 0x401DF554, 0x401DF6B8, 0x401DFAA4, 0x401DF95C, 0x401DFCF0, 0x401DF894, 0x401DFBDC, 0x401DFCDC, 0x401DFD88` |
| USB MMIO | `0x401E0638` | no args; thunk to `0x40055D50` |
| object | `0x401E0644` | `0x401BD1FC(0)` then `*(u16*)ret = 0` |
| signal | `0x401E0654` | `0x401E0090(0, empty)` |

The task-create `r0` argument is the TCB pointer returned by the immediately preceding
`malloc`; the script proves no instruction between the `BL malloc` and the task create writes
`r0` (data flow, not assumption).

---

## 5. Dependency characterisation (why nothing is `appInit`-only)

### 5.1 `malloc 0x40020D28` (D1)

```
0x401E020C  ldr r3,=0x40020D28 ; blx r3 ; (NULL → log "Can not alloc mem buf")
0x40020D28  ldr r3,=0x40E4AEB8 ; ldr r1,[r3,#8] ; ldr r2,[r3,#0xC] ; mov r3,#0x8000
            bl 0x40020C6C
```

The heap descriptor `0x40E4AEB8` is initialised by the RTOS start cluster
(`0x4002106C`, reached from `0x4001F8DC` ← `0x40049DBC`), but the decisive arm evidence does
not depend on resolving the kernel bootstrap: **the common pre-block itself calls `malloc`**
through `uartInit`'s queue creation, and both arms call `cmdTaskInit`, which allocates its
TCB with the same `malloc`. A mount arm in which this allocator were uninitialised could not
create its own `Cmd` task or UART queue — i.e. the mount arm's console (the only route to
`clbt usb 1 1`) would not exist. This is a consistency argument; actual allocation success is
a runtime fact (§7).

### 5.2 thread creation `0x4001F908` (D2)

Validated index role: `tx_thread_create`-shaped initializer (T-018/T-019). It writes TCB
fields, calls `0x40049DE4` (stack-frame build: writes the initial register frame into the
TCB stack; no globals), then inserts the TCB into the scheduler list under `cpsid i`
(`0x4001F9D0`–`0x4001FA24`). Its callers are `0x4000C378` (`tx_thread_create`, at
`0x4000C3F8`), `0x4001C45C` (`BK_JOB`) and the scheduler-init sibling — i.e. the generic
thread primitive. `cmdTaskInit → 0x4000C420 → 0x4000C378` is exercised on both arms.

### 5.3 queue create `0x4002A310` (D3) and the queue object (D3)

```
0x4002A310  cmp r1,#4 ; movls r6,#0 ; cmp r1,#3 ; orreq r6,#1
            cmp r6,#0 ; beq 0x4002A340        ; depth 1 → valid
0x4002A340  mul r7,r2,r1,lsl#2 ; add r0,r7,#0x38 ; bl 0x40020EC8   ; malloc
0x4002A368  bl 0x40041000                                    ; object init
0x40041000  zero object; store depth/msg; cpsid; insert into BSS list; msr
```

The object initialiser manipulates only its own object, a BSS list head and the CPSR — no
`appInit` object. `uartInit` (common pre-block) creates the console RX queue through the same
helper, with depth 1.

### 5.4 pool create `0x40070CF8` (D4)

`malloc(size+0x40)` then `0x4008A5A0(pool, name, blocksize, block count)`, which zeroes the
first 0x30 bytes of the caller-provided block, links the block list inside that block, and
inserts the pool into a BSS pool list under `cpsid`. The only other direct caller is the
middleware `icatMemoryPool.cpp` class (`configure`/`reserve_alloc`), confirming it is a
generic allocator utility, not an `appInit` facility.

### 5.5 EP register `0x40008F28` (D5)

`0x4000C30C` = `mrs / orr #0x80 / bic r0 / msr cpsr_c / and+eor` — a CPSR interrupt
save/disable/restore, no global. The table base is `0x40E48D5C` (BSS); the function stores
the handler at `[base+4*ep+8]`, increments a counter, and updates the enable-mask bytes at
`+0..+0xD`. An already-registered EP returns early, so the call is idempotent.

### 5.6 MMIO init `0x40055D50` (D7)

`ldr r3,=0x40E4E818; strb #1` then `ldr r3,=0x10005000` and writes offsets `0x100`
(`orr #2`), `0x139`/`0x13a` (8), `0x105` (clear bit 1), `0x176` (mask/or), `0x300`/`0x320`
(zero). No software object is read or created. This is the same USB block whose pin-status
byte is `P` (`0x1000517A`, T-160 C5).

### 5.7 object alloc and signal (D8/D9)

`0x401BD1FC` allocates 0xC from `0x401E09E8`, which selects the small pool (`[0x40FD0D10+0x30]`)
for ≤0x40 bytes and the big pool (`[+0x34]`) for ≤0x200, and logs an error above that. Both
slots are filled by the two pool-create sites earlier in the same body (`0x401E0538`,
`0x401E054C`). `0x401E0090` posts to `[0x40FD0D10 + 0x1C + 4*id]`; queue 0 was created at
`0x401E039C`.

---

## 6. Entry context and the one-shot guard (T168-C8/C9)

```
0x4038D764  usbModeSet(mode)
0x4038D778  cmp r4,#1 ; 0x4038D780 bne 0x4038D874     ; mode != 1
0x4038D784  ldr r5,=0x4138E5C4
0x4038D788  ldrb r3,[r5,#4] ; 0x4038D790 bne 0x4038D97C   ; already enabled -> return
0x4038D794  bl 0x4038EC7C
0x4038D798  bl 0x40025088
0x4038D7A0  bl 0x400251AC(1) ; 0x4038D7A8 beq 0x4038D7C0  ; PHY config; 0 = ok
0x4038D7AC  bl 0x400250B8
0x4038D7C0  ldrb r3,[r5,#5] ; 0x4038D7C4 cmp #0 ; 0x4038D7C8 bne 0x4038D7D4
0x4038D7CC  bl 0x401E024C                     ; <-- the init
0x4038D7D0  strb r4,[r5,#5]                   ; guard = 1
...
mode 0: 0x4038D880 ldrb r11,[r5,#4] ; cmp #1 ; bne 0x4038D97C
        0x4038D910 ldrb r3,[r5,#5] ; cmp #1 ; bne skip ; bl 0x401E0758 ; strb 0
```

* In a fresh mount arm `[+4]==0` and `[+5]==0`, so `usbModeSet(1)` reaches the init exactly
  once; `usbModeSet(0)` returns at `0x4038D888` without touching `[+5]`.
* The `clbt usb 1 1` handler calls `usbModeSet(0)` first (T-163 C16); that call cannot clear
  the guard unless the stack was already enabled, so it cannot suppress the init.
* The three pre-init calls are MMIO/mode helpers; `0x400251AC` writes the `0x10005000` block
  and returns 0 on its normal path (a hardware read `0x40009604` selects the timing), not an
  `appInit`-created object.
* **T168-C9:** a scan of every aligned word in the slice finds exactly two referrers of
  `0x401E024C`: `0x4038D7CC` (the `BL`) and `0x4038D6CC` (`B 0x401E024C`, `0xEAF94ADE`),
  where `0x4038D6CC` has **no** branch or word referrer — a 4-byte thunk immediately before
  `0x4038D6D0`'s prologue. It is dead or runtime-registered (UNKNOWN); if a runtime table
  does point at it, it simply re-enters the same one-shot-guarded init.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No `appInit`-only dependency in `usb_platform_init`'s create-site closure | the init body and one level of helpers (9 functions), all literals resolved; arm membership of each primitive proven by its *other* callers | helper internals deeper than one level that read a global *not* exercised by the cited caller; runtime failure of `malloc`; another image |
| N2 | No semaphore/mutex create in the body | all 43 call sites, every `BLX Rn` resolved | a mutex created inside a called helper (none of the helpers is a mutex create); runtime-created locks |
| N3 | Exactly two referrers of `0x401E024C` | every aligned word: B/BL/BLX(imm) targets and word equality | computed/`bx`/`blx Rn` targets, relative-offset tables, runtime-registered entry points (the `0x4038D6CC` thunk shows this class exists) |
| N4 | The three pre-init `usbModeSet(1)` helpers need no arm service | their bodies: `0x4038EC7C` (MMIO bit loop), `0x40025088`/`0x400250B8` (USB register setup), `0x400251AC` (PHY timing, base `0x10005000`) | helper callees (`0x40009604` etc.) beyond the window; hardware state |
| N5 | Init success ≠ packet flow | not tested here | **USB ISR/DPC producer arming**; USBTARGET targets 0/1 are `appInit`-only (T-160 C8) — absent in the mount arm; the UVC class callbacks are populated at runtime (`USBUVC.BIN`); target-3 (EUC) *is* registered by the `clbt usb 1 1` path (T-163 C16) |

**What the verdict does and does not cover.** It covers *dependency feasibility*: nothing the
init needs is missing when `appInit` never ran. It does **not** say the stack becomes
functional: the DPC producer (USB interrupt) and the target-0/1 registrations are separate
links that this census did not test. Those are the next decision-relevant gaps if the lead
wants end-to-end packet flow, and they are independent of the result here.

---

## 8. Alternatives considered

1. **"The USB tasks are created by `appInit`, so the mount arm has none."** Refuted: all four
   tasks and five queues are created inside `0x401E024C` itself; `appInit` creates the
   `Cmd`/`BK_JOB`/OSD threads, not the USB tasks.
2. **"The create helpers need a queue/task subsystem that only the byte==0 block brings
   up."** Refuted for three of the primitives by direct use in the pre-split/common path
   (`uartInit`) and in both arms (`cmdTaskInit`), and structurally refuted for the other two
   (pool create and EP register touch only caller memory/BSS + CPSR).
3. **"`usb_platform_init` is unreachable in the mount arm, so the question is moot."** It is
   reachable only via the console command in that arm (T-166), but that is an entry gate, not
   a missing dependency; the question asks about the init's own success, which is what §3
   answers. The operator gate remains the route's binding constraint.
4. **"The pool-backed object alloc (`0x401BD1FC`) can fail because the pools do not exist."**
   Ordering refutes it: both pools are created at `0x401E052C/0x401E0544`, before the
   allocation at `0x401E0644`, with no backward branch and no bypass path.
5. **"A mutex is created here, so a missing lock could block init."** No mutex/semaphore
   create is among the 43 call sites.

---

## 9. Ranges and provenance

| Content | VA range (end-exclusive) | Slice offset | Container offset |
|---|---|---|---|
| `usb_platform_init` body | `[0x401E024C,0x401E0664)` | `[0x1E024C,0x1E0664)` | `[0x91C3F6C,0x91C4384)` |
| its literal pool | `[0x401E0664,0x401E0718)` | `[0x1E0664,0x1E0718)` | `[0x91C4384,0x91C4438)` |
| `usbModeSet` entry / guard | `[0x4038D764,0x4038D7D4)` | `[0x38D764,0x38D7D4)` | `[0x9371484,0x93714F4)` |
| mode==1 branch | `[0x4038D778,0x4038D874)` | `[0x38D778,0x38D874)` | `[0x9371498,0x9371594)` |
| dead tail thunk | `[0x4038D6CC,0x4038D6D0)` | `[0x38D6CC,0x38D6D0)` | `[0x93713EC,0x93713F0)` |
| alloc wrapper | `[0x401E020C,0x401E023C)` | `[0x1E020C,0x1E023C)` | `[0x91C3F2C,0x91C3F5C)` |
| `malloc` | `[0x40020D28,0x40020D4C)` | `[0x020D28,0x020D4C)` | `[0x9004A48,0x9004A6C)` |
| heap initialiser | `[0x4002106C,0x40021154)` | `[0x02106C,0x021154)` | `[0x9004D8C,0x9004E74)` |
| thread TCB init | `[0x4001F908,0x4001FAB0)` | `[0x01F908,0x01FAB0)` | `[0x9003628,0x90037D0)` |
| thread stack build | `[0x40049DE4,0x40049E20)` | `[0x049DE4,0x049E20)` | `[0x902DB04,0x902DB40)` |
| `tx_thread_create` (+wrapper) | `[0x4000C378,0x4000C448)` | `[0x00C378,0x00C448)` | `[0x8FF0098,0x8FF0168)` |
| `cmdTaskInit` | `[0x401EFC90,0x401EFD34)` | `[0x1EFC90,0x1EFD34)` | `[0x91D39B0,0x91D3A54)` |
| `sysAppInit` | `[0x40003498,0x40003748)` | `[0x003498,0x003748)` | `[0x8FE71B8,0x8FE7468)` |
| `uartInit` | `[0x4000E2E8,0x4000E448)` | `[0x00E2E8,0x00E448)` | `[0x8FF2008,0x8FF2168)` |
| queue create | `[0x4002A310,0x4002A384)` | `[0x02A310,0x02A384)` | `[0x900E030,0x900E0A4)` |
| queue object init | `[0x40041000,0x400410A8)` | `[0x041000,0x0410A8)` | `[0x9024D20,0x9024DC8)` |
| pool create | `[0x40070CF8,0x40070D68)` | `[0x070CF8,0x070D68)` | `[0x9054A18,0x9054A88)` |
| pool block init | `[0x4008A5A0,0x4008A690)` | `[0x08A5A0,0x08A690)` | `[0x906E2C0,0x906E3B0)` |
| EP register | `[0x40008F28,0x400090BC)` | `[0x008F28,0x0090BC)` | `[0x8FECC48,0x8FECDDC)` |
| CPSR lock | `[0x4000C30C,0x4000C328)` | `[0x00C30C,0x00C328)` | `[0x8FF002C,0x8FF0048)` |
| `UsbBusEvt` create | `[0x401DF1E8,0x401DF20C)` | `[0x1DF1E8,0x1DF20C)` | `[0x91C2F08,0x91C2F2C)` |
| object alloc | `[0x401BD1FC,0x401BD244)` | `[0x1BD1FC,0x1BD244)` | `[0x91A0F1C,0x91A0F64)` |
| object alloc helper | `[0x401E09E8,0x401E0A30)` | `[0x1E09E8,0x1E0A30)` | `[0x91C4708,0x91C4750)` |
| USB MMIO init (+thunk) | `[0x40055D50,0x40055DF0)` | `[0x055D50,0x055DF0)` | `[0x9039A70,0x9039B10)` |
| signal helper | `[0x401E0090,0x401E0124)` | `[0x1E0090,0x1E0124)` | `[0x91C3DB0,0x91C3E44)` |

To decode a word independently:
`word = u32le(FPUPDATE[0x8FE3D20 + (VA − 0x40000000)])`.

---

## 10. Explicit non-claims, and the single best next experiment

**Non-claims.** This report does **not** establish: that any create call returns success on a
device; that the USB interrupt/DPC producer is armed in the mount arm; that USBTARGET
targets 0/1 exist there (they are `appInit`-only and absent; T-160 C8); that the UVC class
callbacks are installed; that a host completes enumeration; that `clbt usb 1 1` is the only
enable route; or that the composed AMPFS route executes. It does not touch the UPD slice,
the other 55 `usbModeSet` sites, or any hardware.

**Why this still matters.** T-166 left the composed route with exactly one USB activation in
the mount arm — the operator command — and the open risk that the stack's *services* might
be `appInit`-only. T-170 (`b7ff9e0`) independently sustained the queue-1 link and named this
trace as the decisive remaining question for the composed route. This task removes that
risk: **the init's dependency closure is arm-available**. The route is now blocked only by
the operator gate (console availability) and by runtime/hardware facts, not by a missing
boot service.

**Single best next experiment.** Trace the **USB DPC producer**: find what calls
`0x401E0090`-style signals or posts to the USBDPC/USBTARGET queues from interrupt context in
the mount arm — i.e. locate the USB interrupt handler and its registration, and check whether
that registration is `appInit`-only or done by `usbModeSet(1)`/the HAL. Bounded start:
callers/signals of queue 3 (`[0x40FD0D10+0x1C+12]`, USBDPC) and of `0x401E0090(3, …)`;
the `0x40056xxx` HAL region and the `0x10005000` interrupt-enable bits written by
`0x40055D50` (`0x100`) and `0x40056594`/`0x40055E88`. That is the last link between "the
stack is up" and "a packet can arrive" without an operator-driven poll. It needs no hardware
and no new permission.

---

## 11. Validator focus

1. Re-derive the 43-site census independently (BL/BLX masks, `BLX Rn` register tracking, pool
   words) and the claim that every create site is a cut-point.
2. Re-derive the arm evidence: `0x400034D0 → 0x4000E2E8 → 0x4000E3DC → 0x4002A310 →
   0x40020EC8 → 0x40020D28`, and `0x4000360C`/`0x400F8758 → 0x401EFC90 → 0x4000C420 →
   0x4000C378 → 0x4001F908`. Confirm the byte polarity at `0x40003608` and that `appInit` is
   the byte==0 branch (`0x40003700`).
3. Re-check the mode==1 guard words (`0x4038D7C0..0x4038D7D0`) and the whole-slice referrer
   census of `0x401E024C` (two branch words, `0x4038D6CC` unreferenced).
4. Check the honesty boundary: does any helper read a global that a *different* arm-only
   path initialises? The most plausible candidate is the `malloc` heap descriptor
   `0x40E4AEB8`; confirm the pre-split use argument or find its initialiser's arm.
