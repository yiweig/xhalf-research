# T-364 — the address-range protection search: the CodeSentry unit (XHF-596)

**Task:** XHF-596 (`T-364`), `disassembly-analyst`. **Date:** 2026-12-08.
**Mode:** static, offline, read-only. **No camera, no USB, no live work, no fix work, no Linear write.**
**Inputs (hash-pinned, re-verified in-script):**
| label | path | base | SHA-256 |
|---|---|---|---|
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | `0x40000000` | `80350bd2…62f1d923` |
| UPD | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | `0x40000000` | `4bdcdb06…f4048976` |
| PA0 | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | `0x00000000` (VA=PA) | `772a6128…f4b13211` |
**Script:** `scripts/disassembly/t364_protection_search.py` (SHA-256 `601c56e0…c7805f7`; `--strings`, `--unit`, `--boot`, `--upd`, `--all`, `--check`; **0 failures**). All ranges `[start, end)`.

---

## 0. Verdict summary

| Item | Verdict | Grade |
|---|---|---|
| **1. A code programs a physical range into an MMIO protection unit** | **YES — the unit is CodeSentry**, an AXI/bus access monitor at **`0x10015000`** (per-core alias **`0x3F00F000`**), programmed through a `set_region` API (`0x40058EF8` → `0x40058D8C`; UPD twin `0x40069ECC`). Each region is a **base/size pair** plus **two master R/W masks**. | **CONFIRMED (unit + API + call sites)** |
| **The exact region covering the APP code `[0x40000000,0x40E38400)` and excluding the window `[0x40E4DF02,0x40E5DF11)`** | **UNKNOWN.** The `set_region` arguments are **linker symbols / config-table values**, not literals: the multiboot loader registers **one** region `base=0x40001820, size=0x40D5D7C0` (broad; it also covers the window), and the table-driven calls (`0x400BC244`, `0x40307A5C`) are not resolved. | **UNKNOWN (resolver named in §7)** |
| **2. Interrupt handlers / status polls** | **YES.** The status/ack register `[0x10015800]` (bits 0/1 = write/read hits; ack by writing 1/2), the dump `FUN_400052D8`, the `[CodeSentry ERR]` log, `Write Hit:`/`Read Hit:` capture, and the `wrapper/os_wrap_irq_init.c` / `axi err` vocabulary. | **CONFIRMED (bytes)** |
| **3. Protection / violation strings** | **YES — the CodeSentry vocabulary** (`[CodeSentry ERR]`, `region%x(%c) [%.8x-%.8x] masters(w%.4hx:r%.4hx)`, `O/b masters`, `Write Hit`, `Read Hit`, `axi err`). The *other* "write protect" strings are **SD-card / COLDDATA / flash** write-protect, **not** a code-range unit. | **CONFIRMED; false positives named** |
| **4. Does the firmware disable it around its own writes?** | **PROVISIONAL.** The **updater** sets `[0x10015860] |= 0x22` at `0x4006AC98` and clears the bits (`&= 0xdd`) at `0x4006ACB8`, **bracketing** a flash-related block (the `0x4007A6D8` delay + a `strh`) between two `0x4007889C` transfer/state calls. This is a **control-byte set/clear around a flash operation**; whether it is a "disable the CodeSentry around its write" is **PROVISIONAL**. The APP-side payload does **not** perform any such clear. | **CONFIRMED (bytes) / PROVISIONAL (semantics)** |

**One sentence:** the held images contain a **CodeSentry AXI/bus access-control monitor** with programmable **base/size regions and per-master R/W masks**; the firmware **programs it at boot**, and the **updater sets/clears a CodeSentry control byte around a flash-related block** (the APP-side payload does not) — so the surviving "physical-address-range protection" hypothesis has a **concrete hardware unit**, but the **exact region covering the code and excluding the window is not pinned by the held bytes** (it needs the live region registers or the datasheet).

---

## 1. The unit found — CodeSentry

### 1.1 The vocabulary (item 3)

The APP string table at `0x40ADA480`–`0x40ADAE30` (UPD twin at `0x4009CCC0`–`0x4009CD80`; **none in PA0**):

| VA (APP) | string | reading |
|---|---|---|
| `0x40ADA4A8` | `codesentry` | the unit's name |
| `0x40ADA4B3` | `cq apb to` | CQ/APB timeout (an AXI/APB error class) |
| `0x40ADA4BD` | `cpu dbg` | CPU debug master |
| `0x40ADA4C5` | `axi err` | **AXI error** |
| `0x40ADA4CD` | `wrapper/os_wrap_irq_init.c` | the **IRQ wrapper** that delivers the error |
| `0x40ADAD76` | `[CodeSentry ERR]` | the error log |
| `0x40ADAD87` | `region%x(%c) [%.8x-%.8x] masters(w%.4hx:r%.4hx)` | **region index, base–limit, master write/read masks** |
| `0x40ADADB8` | `O/b masters(r%.4hx)` | out-of-bounds master mask |
| `0x40ADADCE` | `Write Hit: (addr/info)` | **write-hit capture** |
| `0x40ADADE7` | `Read Hit: (addr/info)` | **read-hit capture** |
| `0x40ADADFE`/`0x40ADAE06`/`0x40ADAE1E` | `-free-` / `-USED-` / `BROKEN` | slot state |

The master-name table just above (`0x40ADACF7`–`0x40ADAD39`: `MAC`, `AUD`, `PERIDMA`, `USB`, `MOE`, **`CPU`**, `VDSP`, `CDSPGPU`, `MJPG`, `DISP`) is the **bus-master enumeration** used with the `masters(w:r)` masks. This is a **region-based bus access-control / monitor**, not a DMA-descriptor log (the `region` log is **not** the DMA block; see §5).

### 1.2 The register block

The dump/ack function `FUN_400052D8` loads its base from `0x400053FC = 0x10015000` and touches:

| VA | access in `FUN_400052D8` | meaning (PROVISIONAL) |
|---|---|---|
| `0x10015800` | `ldr r5,[r4,#0x800]`; `tst r5,#3`; `str r6,[r4,#0x800]` (1/2) | **status/ack** — bits 0/1 = write/read hit; write 1/2 to ack |
| `0x10015804` | read (via the region loop) | region 0 companion |
| `0x10015873` | `ldrb r6,[r4,#0x873]` | **region enable mask** (3 bits) |
| `0x100158A0`/`0x8A4` | `ldr r0/r1` | write-hit **address/info** |
| `0x100158A8`/`0x8AC` | `ldr r0/r1` | read-hit **address/info** |
| `0x10015088` + 2·k | `ldrh` | **master mask A** (per region) |
| `0x10015878` + 2·k | `ldrh` | **master mask A** (per region, alias path) |
| `0x10015880` + 2·k | `ldrh` | **master mask B** (per region) |
| `0x10015888` + 8·k | `str base` (set_region) | **region k base** |
| `0x1001588C` + 8·k | `str size` (set_region) | **region k size/limit** |

The per-core alias `0x3F00F000` (used by `FUN_40004F4C`/`FUN_40005080`) is the **same unit** (the `0x3F00F8xx` reads mirror the `0x100158xx` block; the UPD selects `0x3F00F800` vs `0x3F010000` by MPIDR bit 0).

### 1.3 The dump and the hit capture

`FUN_400052D8` iterates **3 regions** (`0x40005354 cmp r4,#3`), reads each base/limit and the two master masks, and prints
`region%x(%c) [%.8x-%.8x] masters(w%.4hx:r%.4hx)` (`%c` = `V`/`X` from `moveq/movne #0x58/#0x56` at `0x40005340/44`). It then handles the `[0x10015800]` bits:
* bit 0 → print `[CodeSentry ERR]` + the write-hit region (`[0x100158A0]`/`[0x100158A4]`), write **1** to `[0x10015800]`, and poll until clear (`0x40005390..0x400053AC`);
* bit 1 → the read-hit region (`[0x100158A8]`/`[0x100158AC]`, `orr r0,#2`), write **2**, poll (`0x400053D0..0x400053EC`).

So the unit **captures write/read hits per region** and the firmware **dumps and acks** them. The `[CodeSentry ERR]` handler is where a violation is consumed.

---

## 2. The programming path

### 2.1 The `set_region` API

`FUN_40058EF8` (API) → `FUN_40058D8C` (implementation). Arguments (from the disassembly): `arg1` = **master/type selector**, `arg2` = **base**, `arg3` = **size/limit**, plus a `flags` word. The implementation:

```
0x40058DB4 mov  r8,r3                 ; r8 = base
0x40058DB8 ldr  r7,[sp,#0x28]         ; r7 = size/limit
0x40058DF0 ldr  r3,=0x10015000
0x40058DF4 mov  r2,#0x1b
0x40058DF8 str  r2,[r3,#0x800]        ; [0x10015800] = 0x1B  (control bits)
0x40058DFC ldr  r2,[r3,#0x808]
0x40058E00 orr  r2,r2,#0x1b
0x40058E04 str  r2,[r3,#0x808]        ; [0x10015808] |= 0x1B
0x40058E10 ldrb r3,[r3,#0x873]        ; the region enable mask
0x40058E74 orr  r3,r3,r2,lsl r4       ; set the free region bit
0x40058E7C sub  r7,r7,#1
0x40058E90 bic  r7,r7,#0xf            ; size -> 16-byte aligned
0x40058E94 str  r8,[lr,#0x800]        ; region base   at 0x10015888 + 8k
0x40058E98 str  r7,[lr,#0x804]        ; region size   at 0x1001588C + 8k
0x40058E9C strb r3,[r2,#0x873]        ; write the enable mask
```

The master masks are written per region (`0x40058EA0..0x40058EC4`) after masking `r6` with `0xfffe`. So each region is **(base, size, master-write mask, master-read mask)**.

### 2.2 The boot-time call sites

| Call site | Caller | Arguments (as read) |
|---|---|---|
| `0x4000F310` | **the multiboot stage loader** `0x4000F064` (after the stage copy loop) | calls `FUN_4002AC00(r0=2)`; `FUN_4002AC00` registers **`base=0x40001820, size=0x40D5D7C0`** for the type in `r4=2` |
| `0x400BC244` | a config-table walker (type `r5==5`) | calls `FUN_4002AC00` with the table's type |
| `0x40307A5C` | `FUN_403079BC` (config-table driven; type 1/4) | `set_region(r0=r5, r1=r6, r2=r7, r3=…)` from `[r4+4]`/`[r4+8]`/`[r4+0xC]` |
| `0x40058F54` | `FUN_40058EF8` | the API → implementation |

The **multiboot loader is the prime lead**: it is the firmware's own writer of the code region (`0x4000F1A0 add r0,r8,#0x40000000`, `0x4000F1F0 add r0,r0,#0x40000000`), and **after** its copy loop (`0x4000F308 bne 0x4000F0FC`) it calls `FUN_4002AC00(r0=2)` at `0x4000F310`. So the loader **registers the CodeSentry regions after the copies** — consistent with the unit being **enabled after** the boot-time code-region writes (or with the copies using a master the unit allows).

**The regions found are linker-symbol-bounded, not literal:** `0x40001820` and `0x40D5D7C0` are addresses inside the APP's own image/`BSS` span, not `0x40000000`/`0x40E00000`. The `lsr #0x1e` checks (`0x4002AC28`, `0x4002AC44`) test the top two address bits (the region-**class**), not a literal code range. The table-driven calls (`0x400BC244`, `0x40307A5C`) are **not resolved** (see §6).

### 2.3 The updater disables the unit around its own writes (item 4)

The UPD contains the same `set_region` implementation (`0x40069ECC`) and two `0x4007889C` transfer/state calls. Between them it **sets then clears** the CodeSentry control byte:

```
0x4006AC80  bl   0x4007889C          ; transfer/state call 1
0x4006AC8C  ldrb r3,[r5,#0x860]      ; r5 = 0x10015000
0x4006AC94  orr  r3,r3,#0x22        ; set bits 1 and 5
0x4006AC98  strb r3,[r5,#0x860]      ; [0x10015860] |= 0x22
0x4006AC9C  bl   0x4007A6D8          ; a delay (busy-wait)
0x4006ACA8  strh sl,[r3,#0x10]
0x4006ACAC  ldrb r3,[r5,#0x860]
0x4006ACB4  and  r3,r3,#0xdd        ; clear bits 1 and 5
0x4006ACB8  strb r3,[r5,#0x860]      ; [0x10015860] &= 0xdd
0x4006ACC4  bl   0x4007889C          ; transfer/state call 2
```

So the updater **sets/clears `[0x10015860]` bits 0x22 around a flash-related block** (a `0x4007A6D8` delay + a `strh`), between two transfer/state calls. **What is CONFIRMED** is the set/clear of the CodeSentry control byte around a flash operation; **what is PROVISIONAL** is that this is a "disable the unit around its write" (it could be a command/status handshake or a timeout clear). The **APP** (`FUN_40058D8C`, the payload context) has **no such clear** around its code write: the payload's `str`+`DCCMVAU` to `0x4043B580` runs with the unit in its boot-configured state.

---

## 3. The code-region question

### 3.1 What is established

* The unit exists and is **region-based** (base/size + master R/W masks) — **CONFIRMED**.
* The firmware **programs it at boot** (`set_region` from the multiboot loader and config tables) — **CONFIRMED**.
* The **updater sets/clears the CodeSentry control byte `[0x10015860]` bits 0x22 around a flash-related block** — **CONFIRMED (bytes)**; that this is a "disable the unit around its write" is **PROVISIONAL**.
* The **PA-0 boot ROM has no CodeSentry code** (`codesentry` absent; it only reads `[0x10015872]` and has `0x10015000` in its init tables) and it **writes the code region** in a memory-test loop (`0x0B220: lsl r0,r1,r3; add r0,r0,#0x40000000; str r2,[r0]`). So the unit is **enabled after** the ROM's code-region writes (or the ROM's writes use a permitted master).

### 3.2 What is not established

**The exact region covering `[0x40000000,0x40E38400)` and excluding the window `[0x40E4DF02,0x40E5DF11)`.** The evidence points the right way (the loader registers regions after the copy; the updater disables around its writes; the unit has base/size + master masks), but the **literal** base/limit of the CPU-relevant region is **not in the held bytes**:

* The multiboot loader's region `[0x40001820, +0x40D5D7C0)` is **broad** and also covers the window; it is **not** the code-vs-window differentiator by itself. (The second candidate at `0x40000954` is in a `bne` branch that is **not taken** in the normal path: `0x40000954 >> 30 = 0 != 1` returns at `0x4002AC4C`.)
* The config-table calls (`0x400BC244`, `0x40307A5C`) take their values from a **runtime/board table** (the `0x4004B428` getter), not from a literal pair in the slice.
* No instruction in the three images forms a literal `(0x40000000, 0x40E00000)` / `(0x40000000, 0x40E38400)` base/limit pair near an MMIO store (the constant search in §6).

So the **exact region is UNKNOWN**; the hypothesis is **supported in class** (there is a physical-address-range protection unit and the firmware programs it) but **not numerically pinned**.

---

## 4. The fault / IRQ path (item 2)

* The `[CodeSentry ERR]` log and the `Write Hit:`/`Read Hit:` capture are consumed by `FUN_400052D8`, which **acks** by writing 1/2 to `[0x10015800]` and polls until clear.
* The `wrapper/os_wrap_irq_init.c`, `axi err`, `cq apb to`, and `cpu dbg` strings (`0x40ADA4B3`–`0x40ADA4CD`) show the unit's error is delivered as an **IRQ** through an OS wrapper, and `cpu dbg` indicates a debug/CPU-master error class.
* `FUN_40004F4C` (the `0x3F00F000` alias) reads `[0x3F00F800]`, `[0x3F00F844]`, `[0x3F00F848]`, compares `r7` to `3`/`4`, and logs a **"Program dead"/fault** message (the `0x40ADAAE1 'Program dead @[%.8x]%.8x SP:%.8x'` / `0x40ADAB03 'FaultAddr[%p] st%.4hx'` cluster) — the **fault reporter**.

**Timing:** the unit's error is **interrupt-driven** and the status is **latched** (`[0x10015800]` bits). The delayed/variable wedge (1 / ~5 / <7 min) is **consistent with an unhandled or repeatedly-refiring CodeSentry error IRQ** (the handler logs/acks, but the payload does not install one; a re-executing fault could spin) or with a **bus stall** that propagates later. The exact timing link is **UNKNOWN** from the held bytes; the unit's error semantics are not fully described in the strings.

---

## 5. The strings sweep — true positives and false positives

The full vocabulary sweep (protection / violation / watch / region / write-protect) over the three images gives:

**True positives (the CodeSentry unit):** `[CodeSentry ERR]`, `region%x(%c) [%.8x-%.8x] masters(w%.4hx:r%.4hx)`, `O/b masters`, `Write Hit:`, `Read Hit:`, `axi err`, `cq apb to`, `wrapper/os_wrap_irq_init.c` — **APP + UPD, none in PA0**.

**False positives (not a code-range unit):**
* `SD Write Protected` / `Set SD Write Protect` / `PERM_WRITE_PROTECT` / `TMP_WRITE_PROTECT` (`0x40B518E1…`, `0x40AE4955…`) — **SD card** write-protect (CSD bits).
* `disable RES_A write protect` / `enable RES_A write protect` (`0x40C03E28/45`) — a **COLDDATA resource-A** record write-protect (the `0x1025`/`0x1026`/`COLDDATA.BIN` path), not a code region.
* `disable write protect` / `enable write protect` (`0x40C081C0/DD`) — an SD/UI write-protect action.
* `ramdisk Wr protect` (`0x40B8C2E7`) — a ramdisk filesystem flag.
* `region memory alloc fail!` (`0x40C01D19`) — an image/decode region, not the bus unit.
* `region%x…` at the **DMA** block (`0x10015840`/`0x10015844`) — the DMA channel region descriptor (`Sz/Len/Burst/Lock`, `0x40ADAD39`), **separate** from the CodeSentry region block (`0x10015888`).
* `watchpoint` strings (`0x40AE324B…`) — **EJTAG** debug watchpoints, not the production unit.

---

## 6. Search classes and blind spots

**Classes searched:** (a) all `0x10000000`-class MMIO accesses with a base-register constant tracker (aligned linear + per-function disassembly); (b) the `0x10015000`/`0x3F00F000` CodeSentry block (loads/stores, base+index, `ldr-pc` constants); (c) all `BL` sites to the `set_region` API/impl and to `FUN_4002AC00`; (d) the UPD's `[0x10015860]` set/clear; (e) a full string sweep for the protection/violation vocabulary; (f) literal-constant scans for `0x40000000`/`0x40E00000`/`0x40E38400`/`0x40E4DF02`/`0x40E5DF11` near MMIO stores; (g) the PA-0 boot ROM's `0x10015000` literals and its code-region write loop.

**Blind spots:** resolved/indirect calls (`BLX Rn`, table dispatch); the **runtime board/config table** behind `0x400BC244`/`0x40307A5C` (the values are not literals in the slice); computed base registers; Thumb-only code; the **runtime** CodeSentry register contents (the base/size/masks are written at boot and are **not** in the file); the **datasheet semantics** of the CodeSentry error (IRQ vs stall vs ack).

**Why the exact range is a scoped negative:** the unit and its programming **are** in the held bytes, but the **values** the CPU-relevant region receives come from linker symbols and a runtime table. The **only** ways to resolve the exact `[base, size)` are (i) a **live read of `0x10015800..0x100158AC`** after a normal boot (the region registers), or (ii) the **SPCA6500 datasheet / BSP source** for the CodeSentry region API and the board table. Both are outside the held images.

---

## 7. Grades

| Claim | Grade |
|---|---|
| The CodeSentry unit exists at `0x10015000` (alias `0x3F00F000`) | **CONFIRMED** (strings + register block + dump/ack) |
| It is region-based (base/size + master R/W masks) and the firmware programs it | **CONFIRMED** (`set_region` API + boot call sites) |
| The updater sets/clears `[0x10015860]` bits 0x22 around a flash-related block | **CONFIRMED (bytes); PROVISIONAL (the "disable around its write" semantics)** |
| The multiboot loader registers regions after its code-region copy | **CONFIRMED** (`0x4000F310` call site + the copy loop) |
| The exact region covering the code and excluding the window | **UNKNOWN**; resolver named (§6/§8) |
| The fault is delivered as an IRQ / captured as a write hit | **PROVISIONAL** (the strings and status/ack support it; the exact error semantics are not in the images) |
| The delayed timing is the CodeSentry error | **UNKNOWN** (a plausible mechanism, not established) |

---

## 8. Evidence index (exact VAs / bytes)

| Item | Value |
|---|---|
| CodeSentry strings | `0x40ADA4A8` (`codesentry`), `0x40ADAD76` (`[CodeSentry ERR]`), `0x40ADAD87` (region log), `0x40ADADB8` (`O/b masters`), `0x40ADADCE`/`0x40ADADE7` (`Write/Read Hit`) |
| Unit base | `0x10015000`; per-core alias `0x3F00F000` |
| Status/ack | `[0x10015800]` (bits 0/1; ack 1/2) |
| Enable mask | `[0x10015873]` |
| Region base/size | `[0x10015888+8k]` / `[0x1001588C+8k]` |
| Master masks | `[0x10015878+2k]`, `[0x10015880+2k]` |
| Dump/ack | `FUN_400052D8` `0x400052D8` |
| `set_region` API / impl | `FUN_40058EF8` / `FUN_40058D8C` |
| Boot call | multiboot loader `0x4000F310` → `FUN_4002AC00(r0=2)` → `base=0x40001820,size=0x40D5D7C0` (one region, normal path) |
| UPD set/clear | `[0x10015860] |= 0x22` at `0x4006AC98`, `&= 0xdd` at `0x4006ACB8`, around a `0x4007A6D8`/`strh` block between two `0x4007889C` calls |
| UPD twin | `FUN_40069ECC`; `[0x4009CCFB]` strings |
| PA-0 | no CodeSentry code; reads `[0x10015872]` at `0x0B20C`; writes `0x40000000+(i<<n)` at `0x0B220` |
| Script | `scripts/disassembly/t364_protection_search.py` (`--check` 0 failures) |

---

## 9. Single best next experiment

**A live, read-only dump of the CodeSentry region registers after a normal boot** — `0x10015800`, `0x10015808`, `0x10015873`, `0x10015878..0x1001589F`, and the `0x3F00F800` alias — via the already-proven `0x1027` read mechanism (no writes, no armed slots). It answers the one open number: **the exact base/size and master masks the CPU holds for the code region and the window**. If the region is `[0x40000000, 0x40E00000)` with the CPU write mask clear, the hypothesis is closed; if it is not, the CodeSentry unit is a **monitor** and the wedge mechanism is elsewhere. The datasheet/BSP is the fallback if the live read is refused.

*Offline, read-only, no camera. The lead integrates this with the T-360/T-361 elimination and owns the canonical grades.*
