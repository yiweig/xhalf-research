# T-363 Part 1 — the dispatch data structures for the small-screen draw (XHF-597)

**Task:** XHF-597 (`T-363` Part 1), `disassembly-analyst`. **Date:** 2026-12-08.
**Mode:** static, offline, read-only. **No camera, no USB, no live work, no design/fix.**
**Inputs:** the hash-pinned 2.00 APP slice
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (14,910,464 B, SHA-256
`80350bd2…62f1d923`, re-verified in-script); the function index; T-343 (the layer selector),
T-345 (the 27-table finding), T-344, T-353b, T-356b (the runtime-registration proof), T-364
(the CodeSentry context).
**Script:** `scripts/disassembly/t363_structures.py` (SHA-256 `c9754651…54fb29c`; `--all`,
`--check`; **0 failures**). All ranges `[start, end)`; `VA = 0x40000000 + file_offset` **PROVISIONAL**.

---

## 0. Verdict summary

| Item | Finding | Grade |
|---|---|---|
| **1. The OSD block `0x40D7BCE0`** | A **static OSD format/geometry context** (floats `1.0f`, dimensions, the active-layer byte at `+0x14`). `FUN_401FF9D4` writes the layer (`strb r0,[r3,#0x14]`); `FUN_401FF9E4` reads it. **No draw-callback pointer** in the block: the `0x401Fxxxx` readers use it as an OSD context and pass the layer as an argument. | **CONFIRMED-scoped** |
| **2. The 27-entry table `0x404E40A8`** | A **static (image, read-only) array of 27 code pointers**. `FUN_404E3C80` copies it into the **fixed BSS descriptor `0x413D1C28`** at `+0x354..+0x558`; element 4 (`0x404E05DC`, the FSIM-preview caller) lands at **`0x413D2014`** (`= base+0x3EC`). | **CONFIRMED (bytes)** |
| **3. The sibling descriptor fills** | **Eight** sibling fills, each into a **fixed BSS descriptor base**: `0x413D228C`, `0x413D2504`, `0x413D2550`, `0x413D259C`, `0x413D2640`, `0x413D1C28`, `0x413D21F4`. Each copies 2–23 code pointers at fixed offsets. | **CONFIRMED (bytes)** |
| **4. The runtime dispatch** | `FUN_404E3BAC` (`CommBtPairMenuCreator`) reads **`[0x413B5B94]`** → the descriptor object → `r3=[r2+0x20]` (**the draw callback**), `r0=[r2+8]`, `r2=[r2+0x28]` (argument), `blx r3` @`0x404E3C08`. | **CONFIRMED (bytes); the descriptor object's provenance PROVISIONAL** |
| **The sub-LCD FSIM dispatch** | `FUN_405621D4` uses the **static byte table `0x40BD5984`** (image, read-only) and **direct tail-calls** to `0x402294D4`/`0x402298E0`/`0x4022A338` — **no data-pointer slot**. | **CONFIRMED (bytes)** |
| **The small-screen film-sim draw #0 `0x4043B580`** | Reached only by the **`dosd` debug command** (`FUN_4066C888` case 5; T-356b); not in any of these descriptors. | **CONFIRMED-scoped** |

**One sentence:** the **writable** draw-callback dispatch points are the **fixed BSS descriptors** —
most importantly the **global pointer slot `0x413B5B94`** (whose object's `+0x20` is `blx`ed) and
the **27-entry RAM copy at `0x413D1C28+0x354..+0x558`** (element 4 = the FSIM-preview caller at
`0x413D2014`) — while the sub-LCD FSIM selection is a **static byte table + direct calls**, so it has
no data-pointer slot; the OSD `0x40D7BCE0` block is the layer/geometry context, not a callback table.

---

## 1. The OSD block at `0x40D7BCE0` (item 1)

The block is **static initialised data** in the APP image (`0x40D7BCE0 < 0x40E38400`):

```
0x40D7BCE0 0x000000FF  0x40D7BCE4 0x00180003  0x40D7BCE8 0xFFFF0018
0x40D7BCEC 0x3F800000  0x40D7BCF0 0x3F800000  0x40D7BCF4 0x00000014  <- the active layer
0x40D7BCF8 0x00000013  0x40D7BCFC 0x00180041  0x40D7BD00 0x44460018 ...
```

* `FUN_401FF9D4` (`0x401FF9D4`) is the **layer setter**: `ldr r3,=0x40D7BCE0; strb r0,[r3,#0x14]`
  (`0x401FF9D4..0x401FF9DC`). `FUN_401FF9E4` (`0x401FF9E4`) is the getter:
  `ldrb r0,[r3,#0x14]`.
* The block is read by **45 LDR-literal sites**, all in the OSD library `0x401F6FD0..0x4021xxxx`
  (the `OSDFont`/`OSDLib`/`OSD_*` functions). Those functions read **format/geometry** fields
  (`+0x00`…`+0x38C`) and pass the **layer** as an argument to the drawing helpers
  (`FUN_401FB8B0` etc.). **No field is loaded and `blx`ed**; the block is **not a dispatch table**.
* The `0x40D7BCE0+0x14` layer byte is a **configuration** value (which OSD layer the subsequent
  draw calls target), **not a function pointer**. A data write to it changes the layer, not the
  control flow.

**Grade: CONFIRMED-scoped** (the block is the OSD context; no callback pointer). Blind spot: a
computed offset into the block (`base + index`) not visible in the aligned readers.

---

## 2. The 27-entry table `0x404E40A8` and its RAM copy (item 2)

The table is a **static array of 27 code pointers** in the image (`0x404E40A8..0x404E4114`):

```
0x404E3BAC 0x404E010C 0x404E0ECC 0x404E29EC 0x404E05DC 0x404E2708 0x404E2C68 ...
0x404E1814  (element 26)
```

`FUN_404E3C80` (`CommBtPairMenuInit`) loads the **fixed BSS descriptor base `0x413D1C28`**
(`ldr r4,[pc,#0x410]` @`0x404E3C84` → pool `0x404E409C` = `0x413D1C28`) and copies the table +
builds three sub-descriptors. The **code-pointer stores** are at **fixed addresses**:

| Callback | Field | Fixed address |
|---|---|---|
| element 0 `0x404E3BAC` | `+0x354` | **`0x413D1F7C`** |
| element 2 `0x404E29EC` | `+0x3E8` | `0x413D2010` |
| **element 4 `0x404E05DC` (FSIM preview)** | `+0x3EC` | **`0x413D2014`** |
| element 5 `0x404E2708` | `+0x3F0` | `0x413D2018` |
| element 6 `0x404E2C68` | `+0x41C` | `0x413D2044` |
| element 7 `0x404E058C` | `+0x420` | `0x413D2048` |
| element 8 `0x404E0930` | `+0x424` | `0x413D204C` |
| … | … | … |

The descriptor `0x413D1C28` is **static BSS** (fixed global, not heap). `FUN_404E4114` (the
table-end caller) also writes the descriptor's `+0x08`/`+0x0C`/`+0x10`/`+0x24`/`+0x26` and
`0x413D1F60+0x1008/+0x100C`.

**Grade: CONFIRMED (bytes).** The **RAM copy** is the writable object; the image table is read-only.

---

## 3. The sibling descriptor fill functions (item 2)

The `0x404Exxxx` module contains a **class** of descriptor-fill functions that copy 2–23 code
pointers into a **fixed BSS descriptor base**. The census (from the built bytes, `--all`):

| Fill function | Descriptor base (fixed BSS) | Copied code pointers (first addresses) |
|---|---|---|
| `FUN_404E3C80` ("CommBtPairMenuInit") | **`0x413D1C28`** | 22 stores; the 27-table copy at `+0x354..+0x558` |
| `FUN_404E66B4` | **`0x413D228C`** | 23 stores at `0x413D22A8..0x413D247C` |
| `FUN_404E6D40` | **`0x413D2504`** | 3 at `0x413D2520/24/28` |
| `FUN_404E7044` | **`0x413D2550`** | 3 at `0x413D256C/70/74` |
| `FUN_404E7348` | **`0x413D259C`** | 3 at `0x413D25B8/BC/C0` |
| `FUN_404E76E4` | **`0x413D1C28`** | 3 at `0x413D2604/08/0C` |
| `FUN_404E7920` | **`0x413D2640`** | 3 at `0x413D265C/60/64` |
| `FUN_404E4488` / `FUN_404E4338` | **`0x413D21F4`** | 2 at `0x413D2210/18` |

**Every base is a fixed global in the `0x413D1xxx`–`0x413D2xxx` BSS region**, and every callback
field is at a **fixed offset**. None is a heap allocation reached only through a runtime pointer
(though a per-mode creator may re-point a global to a heap object; the *copied callback slots* here
are in the fixed descriptors). **Grade: CONFIRMED (bytes).**

---

## 4. The runtime dispatch and the sub-LCD selection (item 3)

### 4.1 `FUN_404E3BAC` — the data-pointer dispatch

`FUN_404E3BAC` (`CommBtPairMenuCreator`, `0x404E3BAC`) builds a local frame (`FUN_404E3AB0`), then:

```
0x404E3BF4 ldr r3,=0x413B5B94
0x404E3BF8 ldr r2,[r3]        ; r2 = the current descriptor object
0x404E3BFC ldr r3,[r2,#0x20]  ; r3 = the DRAW CALLBACK
0x404E3C00 ldrh r0,[r2,#8]    ; r0 = an id/argument
0x404E3C04 ldr r2,[r2,#0x28]  ; r2 = the callback argument
0x404E3C08 blx r3
```

So the **runtime-registered draw callback** is `[descriptor + 0x20]`, and the **stable indirection**
is the **fixed global `0x413B5B94`**. `0x413B5B94` is read by a large set of `0x40208xxx`/`0x404Exxxx`
functions (the OSD/menu code); its **writer** (the per-view creator that installs the descriptor) is
**not resolved** in this pass — the descriptor object's provenance (fixed vs heap) is **PROVISIONAL**.
What is **CONFIRMED** is the **dispatch chain**: `[0x413B5B94] → [+0x20] → blx`.

### 4.2 `FUN_405621D4` — the sub-LCD FSIM selection is **code**, not a pointer

The sub-LCD dispatcher (T-345's `FUN_405621D4`) does:

```
0x40562214 bl FUN_40561F64           ; map the PB info -> display index
0x4056221C ldrb r1,[r6,#0x1a0]       ; the display index (0..0x28)
0x40562238 add r3,r5,r1              ; r5 = 0x40BD5984 (static byte table)
0x4056223C ldrb r2,[r3,#0x30]
0x40562240 ldrb r0,[r3,#0x59]
0x40562244 ldrb r4,[r3,#0x82]
0x40562248 ldrb r1,[r3,#0xab]
0x4056224C ldrb ip,[r3,#0xd4]
0x40562250 ldrb r3,[r3,#0xfd]
0x4056226C b 0x402294D4              ; FSIM drawer
0x40562284 b 0x402298E0              ; FT1 filter drawer
0x4056229C b 0x4022A338              ; the third drawer
```

The table `0x40BD5984` is **static image bytes** (`0x40BD5984 < 0x40E38400`), and the entries are
**bytes** selecting a drawer; the drawers are **direct tail-calls** (`b 0x402294D4` etc.). **There is
no function pointer to swap** in this dispatch path. The `0x40BD5984` table is read-only image, not
a RAM descriptor.

**Grade: CONFIRMED (bytes).** The sub-LCD FSIM **selection** is a static table; the actual drawers are
called directly.

### 4.3 The film-sim `dosd` sink #0

`ViewOsdSubDrawFilmSimulatio` (`0x4043B580`) is reached only from the **`dosd` debug command**
(`FUN_4066C888` case 5, `BL 0x4066D060`; T-356b §2.2) and is **not** in the 27-table or any descriptor
fill. So the **small-screen film-sim draw** that a review/USB round would exercise is the **UI
sub-LCD FSIM drawer** (`0x402294D4` via `FUN_405621D4`), or the **FSIM-preview caller** element 4
(`0x404E05DC`) in the `0x413D1C28` descriptor — **not** the debug #0. **Grade: CONFIRMED-scoped.**

---

## 5. The intercept set (ranked by stability)

A **data-pointer design** swaps a **callback pointer in RAM**. The candidates, with their address /
indirection, writer, reader (dispatch), and what a wrapper in the window would intercept:

| Rank | Slot | Address / indirection | Writer | Reader (dispatch) | What a swap intercepts |
|---|---|---|---|---|---|
| **1** | **`0x413B5B94`** (fixed global pointer slot) | the global; `[0x413B5B94]` = the descriptor; `[+0x20]` = the callback | the per-view creator (not resolved; PROVISIONAL) | `FUN_404E3BAC @0x404E3BF8..0x404E3C08` | **every draw** of the current view; the wrapper replaces `[descriptor+0x20]` |
| **2** | **`0x413D2014`** (element 4 `0x404E05DC`, FSIM preview) | `0x413D1C28 + 0x3EC` (fixed BSS) | `FUN_404E3C80 @0x404E3D7C` | the CommBtPairMenu dispatch | the **FSIM-preview** callback (calls `0x402294D4`) |
| **3** | `0x413D1F7C` (element 0 `0x404E3BAC`) | `0x413D1C28 + 0x354` | `FUN_404E3C80 @0x404E3CD0` | the same descriptor's dispatch | the menu's first item callback |
| **4** | `0x413D22A8`… (`FUN_404E66B4` descriptor) | `0x413D228C + 0x1C…` | `FUN_404E66B4` | its menu dispatch | the second menu's callbacks |
| **5** | `0x413D2520`/`0x413D256C`/`0x413D25B8`/`0x413D2604`/`0x413D265C` | the sibling fixed descriptors | `FUN_404E6D40`/`0x404E7044`/`0x404E7348`/`0x404E76E4`/`0x404E7920` | their dispatches | those menu callbacks |
| **6** | `0x40D7BCE0 + 0x14` | fixed global **byte** | `FUN_401FF9D4` | the OSD draw calls | **not a callback** (layer selection only) |
| — | `0x40BD5984` | static **image** byte table | nobody (read-only) | `FUN_405621D4` | **not writable** |

**Ranking rationale:** a **fixed global pointer slot** (`0x413B5B94`) is the most stable — one 4-byte
write changes the whole descriptor, and its `+0x20` is the `blx` target. The **fixed callback slots**
in the `0x413Dxxxx` descriptors are the next most stable (a direct 4-byte write to a known address).
The layer byte and the static byte table are **not** control-flow pointers.

---

## 6. The minimal read set to confirm the runtime layout

Read-only payload snapshot (no writes, no armed slots) — the smallest set that answers
"which descriptor is live, and where is its callback":

| Address | Length | What it answers |
|---|---|---|
| `0x413B5B94` | 4 B | the **current descriptor pointer** |
| `[0x413B5B94]` | 0x40 B | the descriptor's `+0x08` (id), **`+0x20` (draw callback), `+0x28` (arg)** |
| `0x413D1C28` | 0x560 B | the CommBtPairMenu descriptor (the 27 RAM-copied callbacks; element 4 at `+0x3EC`) |
| `0x413D228C` | 0x240 B | the `FUN_404E66B4` descriptor |
| `0x413D2504` / `0x413D2550` / `0x413D259C` / `0x413D2640` / `0x413D21F4` | 0x40 B each | the sibling fixed descriptors |
| `0x40D7BCE0` | 0x40 B | the OSD context + the active layer byte (`+0x14`) |
| `0x40BD5984` | 0x6A9 B | the sub-LCD display byte table (static; answers the FSIM/FT1 selection) |

The **first two rows** are the minimal decisive read: if `[0x413B5B94]` is a live descriptor and its
`+0x20` is a plausible code pointer, the data-pointer route has a target. The descriptor block reads
answer the **per-mode** layout; the OSD block answers the layer; the table answers the sub-LCD
selection.

---

## 7. Grades and blind spots

| Claim | Grade |
|---|---|
| `0x40D7BCE0` is the OSD context; `+0x14` is the active layer; **no callback field** | **CONFIRMED-scoped** |
| The 27-table `0x404E40A8` is static; `FUN_404E3C80` copies it to fixed BSS `0x413D1C28+0x354..` | **CONFIRMED (bytes)** |
| Element 4 (`0x404E05DC`, FSIM preview) lands at `0x413D2014` | **CONFIRMED (bytes)** |
| Eight sibling fills into fixed BSS descriptor bases | **CONFIRMED (bytes)** |
| `FUN_404E3BAC` dispatches `[0x413B5B94]→[+0x20]→blx` | **CONFIRMED (bytes)** |
| The `0x413B5B94` descriptor object's provenance (fixed vs heap) | **PROVISIONAL** (writer not resolved) |
| The sub-LCD FSIM selection uses the static byte table `0x40BD5984` + direct tail-calls | **CONFIRMED (bytes)** |
| #0 `0x4043B580` is a `dosd` debug-command sink, not in these descriptors | **CONFIRMED-scoped** (T-356b) |

**Blind spots:** the writer of `0x413B5B94` (a per-view creator; not resolved); computed/indirect
stores into the descriptors; the runtime contents of the `0x413Dxxxx` BSS (written at boot, not in
the image); a per-mode creator that re-points a global to a **heap** object (the global remains the
stable indirection, but the object's address is runtime-only).

---

## 8. Evidence index (exact VAs / bytes)

| Item | Value |
|---|---|
| OSD block / layer | `0x40D7BCE0`, layer `+0x14`; setter `0x401FF9D4` (`strb r0,[r3,#0x14]`), getter `0x401FF9E4` |
| 27-table | `0x404E40A8`..`0x404E4114` (static) |
| Descriptor fill | `FUN_404E3C80` (`0x404E3C80`), base `0x413D1C28` (`ldr r4,[pc,#0x410]` @`0x404E3C84`) |
| Element-4 slot | `0x413D2014` (`str r0,[r4,#0x3EC]` @`0x404E3D84`) |
| Sibling bases | `0x413D228C`, `0x413D2504`, `0x413D2550`, `0x413D259C`, `0x413D2640`, `0x413D21F4` |
| Dispatch | `FUN_404E3BAC`; `ldr r3,=0x413B5B94` @`0x404E3BF4`; `ldr r3,[r2,#0x20]` @`0x404E3BFC`; `blx r3` @`0x404E3C08` |
| Sub-LCD table | `0x40BD5984` (static bytes); `FUN_405621D4` `ldrb r1,[r6,#0x1a0]` @`0x4056221C`; tail-branches `0x402294D4`/`0x402298E0`/`0x4022A338` |
| #0 sink | `0x4043B580`; `BL 0x4066D060` in `FUN_4066C888` case 5 (T-356b) |
| Script | `scripts/disassembly/t363_structures.py` (`--check` 0 failures) |

---

## 9. Single best next experiment (for Part 2)

**A read-only snapshot of `0x413B5B94` (4 B) and `[0x413B5B94]` (0x40 B)** after a normal boot, in a
review/USB state, via the proven `0x1027` read mechanism (no writes, no armed slots). It answers the
one unresolved fact — **what descriptor is live and what `+0x20` holds** — and therefore whether the
`0x413B5B94` slot (rank 1) or the fixed `0x413D2014` FSIM-preview slot (rank 2) is the right
data-pointer intercept target for the Part 2 design.

*Offline, read-only, no camera. The lead integrates this with the T-364 CodeSentry finding and owns
the canonical grades; the patch-engineer's Part 2 design follows.*
