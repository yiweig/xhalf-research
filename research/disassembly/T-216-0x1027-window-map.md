# T-216 — Consumer map of the F79 host→RAM window `[0x40E4DF02, 0x40E5DF12)`

**Task:** T-216 (`disassembly-analyst`, Linear XHF-383). Static, read-only, offline. Owner approval for static analysis recorded 2026-11-24; **no hardware, no writes, no extraction, no Linear/Notion writes**.
**Script:** `python3 -I scripts/disassembly/t216_window_map.py` → **15 PASS, 0 FAIL**, exit 0 (exit 2 on slice-hash mismatch, exit 1 on a self-check failure). `--slots`, `--full`, `--gaps`, `--check` select output; output is deterministic (two runs byte-identical).

## 0. Provenance and conventions

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (recomputed by `xhalf.load_slice("app")` on every run) |
| Address model | `VA = 0x40000000 + file_offset` (**PROVISIONAL**); physical load address UNKNOWN. Slice end `0x40E38400`. All ranges end-exclusive. |
| Window | `[0x40E4DF02, 0x40E5DF12)` = 65,552 B (`0x10010`) — F79 reach: `REC + uxth(P1)` with a 16-byte copy, so the last write is `0x40E5DF01..0x40E5DF11` |
| Record | `[0x40E4DF02, 0x40E4E302)` = the persisted COLDDATA record (T-211/T-213). The map's value is the other **63.5 KiB** |
| Decoding | A32 little-endian. Two independent decoders: this script's own field decoder and **Capstone 5.0.7** as a class cross-check; any disagreement downgrades the instruction to `other` (not followed). |
| Not used | Linux rootfs / AbilityWiFi binaries, `research/calibration/`, REA on a whole-container image, web, device, Linear writes |

Link grades: **DIRECT / DATA FLOW / INDIRECT TARGET RESOLVED / UNKNOWN**. Claim grades: PASS / FAIL / INCONCLUSIVE.

## 1. Headline

1. The window is **not** inert padding: 1,458 distinct (site, address, access-type) tuples in 325 functions reference 425 distinct addresses inside it. But the references are **clustered in the first ~0x1258 bytes**; the top **60,858 bytes (92.9%) — `[0x40E4F158, 0x40E5DF12)` — carry no constant-address reference at all** in the whole slice (scoped, §6).
2. **Two function-pointer slots inside the window are consumed by `blx`**: `0x40E4E3F4` (3 consumers) and `0x40E4F12C + 0x20·k` (1 consumer, runtime index). An F79 write of 16 bytes can overwrite either (offsets `0x4F2` and `0x122A`). **Reach: DIRECT. Consumption: DIRECT. Actual execution of host bytes: UNKNOWN** (needs RAM execute permission and the call path — §5.3).
3. Because `0x1027` accepts *any* `uxth(P1)` and *repeats*, the host can **fill the entire 64 KiB window with arbitrary bytes**, not merely corrupt one slot. That makes the window itself a candidate payload/landing region — the H12-relevant consequence — with executability UNKNOWN.
4. The largest pointer-bearing objects are: an **SD/MMC driver descriptor at `0x40E4E3E0`** (name pointer at +8, callback at +0x14, flag at +0x10, state at +0x1C) and a **VFS/FileInfo object at `0x40E4E8A0`** whose per-record fields are at `+0x878`/`+0x88C` from a base that advances by 0x20 per record (`0x40E4F118`, `0x40E4F12C`, `0x40E4F138`, `0x40E4F14C`, …). Both are install-then-call, not static tables.
5. The COLDDATA record (`offset 0..0x3FF`) is the best-consumed part (3,157 refs, 247 addresses, 146 functions), but it is **passive state**: no record field is consumed as an address or branch target in this census.

## 2. Method and what it can and cannot see

The window has no image bytes (BSS above the slice end), so every fact below is derived from **code that computes its address**.

* **Anchors.** A whole-slice sweep keeps every `LDR`-literal pool word whose value can address the window: values inside `[WIN_LO, WIN_HI)` plus values up to one window-length below `WIN_LO` (a base below the window plus a positive constant can land inside). Result: **209 distinct pool values, 2,368 sites**.
* **Regions.** Each anchor site is resolved to its enclosing function (Ghidra index boundary when present — 829 regions — else a backward `push {…,lr}` search — 479 regions); **1,308 regions** are disassembled.
* **Dataflow.** The pool value seeds its destination register and a path-sensitive constant/provenance dataflow (≤8 states per instruction) follows `mov`, `movw/movt`, `add/sub/and/orr/bic #imm`, `ldr`-literal and register copies, and records: constant-address loads/stores, **base + runtime index** accesses (`computed`), calls receiving window addresses in r0–r3, pointer-chase events (value *read from* a window slot then dereferenced), and indirect branches (`blx r`, `bx r`, `ldr pc,…`, `mov/add pc,…`).
* **Classification** uses the known record layout (T-211/T-213/T-113/T-173) and the index (`FunctionIndex.by_addr`) to separate "inside a function" from data.

**Coverage:** 1,061 of 65,552 bytes (1.6%) are referenced by a *resolved constant address*; the rest is covered only as "no constant reference found".

**Blind spots (explicit):**
1. Accesses through a **pointer passed as an argument** are invisible. Example proved here: `0x40E4E3E8` has twelve recorded store instances (a pointer to the string `"SD"` at `0x40D6546F`) and **never read with a resolved base** — its readers use a pointer parameter, not the constant.
2. **Runtime-indexed** tables are recorded only as `base + index`, not resolved; see `0x40E4E8A0 + 0x14988` (§5.2).
3. Indirect calls/`bx` through values produced by an unanalysed callee (return value, function argument).
4. Pool constants farther than 0x10000 below the window are not followed.
5. `cond != AL` instructions are recorded as accesses but do not propagate constants (conservative).
6. Only A32 is decoded; Thumb-only regions would be skipped silently (the Capstone cross-check drops them, it does not report them as Thumb).

A first-pass decoder error is worth recording as a method control: **`0xE731F211` (`udiv r1,r1,r2`) was initially decoded as `ldr pc,[r1,-r1,lsl #4]!`**, producing three false "control-transfer through the window" hits at `0x4004BC50/0x40051CE0/0x400567F8`. Capstone's independent decode caught it (CTL-10); the divide now has its own mask and the class cross-check blocks every similar collision.

## 3. Census — where the window is referenced

`--slots` reproduces the full per-address table; this is the clustered summary (addresses within 0x20 merged).

| Range | distinct addrs | refs | functions | classification |
|---|---|---|---|---|
| `[0x40E4DF04, 0x40E4E10C]` | 194 | 2,736 | 126 | COLDDATA record fields |
| `[0x40E4E142, 0x40E4E146]` | 3 | 7 | 3 | record |
| `[0x40E4E18A, 0x40E4E18A]` | 1 | 3 | 2 | record |
| `[0x40E4E25C, 0x40E4E274]` | 12 | 62 | 10 | record |
| `[0x40E4E2AE, 0x40E4E313]` | 45 | 410 | 18 | record tail → first BSS words |
| `[0x40E4E334, 0x40E4E478]` | 61 | 1,161 | 60 | SD/MMC descriptor + neighbours |
| `[0x40E4E4A2, 0x40E4E5B0]` | 52 | 1,547 | 81 | second storage/FAT object |
| `0x40E4E5D8, E600, E628, E650, E678, E6A0, E6C8, E6F0, E718, E740, E768` | 1 each | 2–5 | 2–3 | per-object field at `struct+0x20`, stride 0x28 |
| `[0x40E4E810, 0x40E4E87C]` | 25 | 234 | 31 | VFS node fields |
| `[0x40E4E8A0, 0x40E4E8B0]` | 5 | 75 | 20 | VFS object head pointers |
| `[0x40E4F118, 0x40E4F154]` | 16 | 162 | 5 | VFS per-record vtable/state |
| **gap** `[0x40E4F158, 0x40E5DF12)` | **0** | **0** | **0** | **60,858 B with no constant reference** |

Totals: record `0x000..0x3FF` → 3,157 refs / 247 addrs / 146 funcs; above the record → 3,279 refs / 178 addrs / 189 funcs. Hot record fields: `+0x5C`, `+0x10C`, `+0x1C0` (74–92 refs each), `+0x68/+0x6A` (FgBootType/FgUsbMode, 14/16 reads and 27/28 writes), `+0x74` (RawSaveMode, 30 reads / 24 writes), `+0x3E..+0x45` (user-ID), `+0xC4` (language).

Writes into the record come from many functions, not only the Clbt path: e.g. `+0xA` (41 halfword writes), `+0x3C` (20), `+0x68/+0x6A` (27/28), `+0x74` (24). T-211's "no other record stores" was scoped to the Clbt closure (depth ≤ 4 from six roots) and is not contradicted; it is simply narrower than this census.

## 4. Named high-value slots

### 4.1 `0x40E4E3F4` — SD/MMC driver callback pointer (offset `+0x4F2`)

* **Object:** `0x40E4E3E0` (offset `+0x4DE`), 91 direct pool references (26 indexed functions plus 15 unindexed sites). Layout proven by instruction: `+0x10` = u32 flag with a get/set at `0x4004B8B8`; `+0x14` = function pointer; `+0x18` = second pointer setter; `+0x1C` = state/flag; `+0x8` = pointer to the string `"SD"` (`0x40D6546F`, written at `0x4004EBD8`).
* **Installer (single site):** `0x4004B8E0` is a pure setter —
  `E59F3004 ldr r3,[pc,#4]` → pool `0x4004B8EC = 0x40E4E3E0`; `E5830014 str r0,[r3,#0x14]`; `E12FFF1E bx lr`.
  Its only direct caller in the slice is `0x400BC518` (`ldr r3,[sp,#4] ; ldr r0,[r3] ; bl 0x4004B8E0`), a dispatcher that also calls `0x4004E9DC` and `0x4004B900`.
* **Consumers (three `blx` sites, all null-checked first):**

| Site | Function | Instructions | Arguments at the call |
|---|---|---|---|
| `0x4004EFC0` | `0x4004E9DC` (SD/MMC driver; strings `CMD20 support:%d`, `CMD23 support:%d`, `DSR supported`, `Err SD:DMA Fail A0 %x`) | `E59F7A5C ldr r7,=0x40E4E3E0` → `E5973014 ldr r3,[r7,#0x14]` → `E3530000 cmp r3,#0` → … → `E12FFF33 blx r3` | `r0 = 0xFF00 \| [r4+0x6D]`, `r1 = r4+0x4C`, `r2 = 0x10` (`E3800CFF`, `E284104C`, `E3A02010`) |
| `0x4004F948` | `0x4004E9DC` | `E59AC014 ldr ip,[sl,#0x14]` → `E35C0000 cmp ip,#0` → `E12FFF3C blx ip` | `r0 = [r4+0x6D] \| r7<<8`, `r1 = r4+0x4C`, `r2 = 0x10` |
| `0x4004FE54` | `0x4004FC2C` (unindexed) | `E51F7334 ldr r7,=0x40E4E3E0` → `E5973014 ldr r3,[r7,#0x14]` → `E3530000 cmp` → `E12FFF33 blx r3` | `r0 = [r4+0x6D] \| sl<<8`, `r1 = r4+0x4C`, `r2 = 0x10` |

* **Runtime context:** the consumers live in the SD/MMC command path of `0x4004E9DC` (direct callers `0x40022184`, `0x400BC48C`), around the `bl 0x4006F56C` lock/unlock pair. The callback is invoked only when the slot is non-null and the transfer state passes a preceding compare. Because **the F79 primitive itself requires the SD card to be mounted** (EnablePTPAP gate, T-214), this subsystem is active in the same configuration.
* **Signature:** `fn(u32 code_hi_byte, void *buf16, u32 len16)` — a 16-byte command/notification delivery, the same size the host writes.

### 4.2 `0x40E4F12C + 0x20·k` — VFS per-record function pointer (offset `+0x122A`)

* **Object:** `0x40E4E8A0` (offset `+0x99E`), 87 direct pool references in 38 functions; 4 writes / 4 reads at the head, 75 dereferences in 20 functions. `FUN_4005BC7C` (`0x4005BC7C`, strings `FileInfo`, `VfsResource`) initialises a 32-byte-stride record array and installs **code addresses** into it:
  `0x4005BE34 E59F3080 ldr r3,=0x4005B8E4` → `0x4005BE3C E584388C str r3,[r4,#0x88C]` (= `0x40E4F12C` when `r4 = 0x40E4E8A0`), with neighbours `+0x890 ← 0x4005B90C`, `+0x894 ← 0x4005B72C`.
* **Consumer:** `0x4005C5F4` (`FUN_4005c5f4`, strings `AllocNode`, `FindAndFreeNode`) —
  `0x4005C6A8 E59F20DC ldr r2,=0x40E4E8A0`; `0x4005C6AC E0822286 add r2,r2,r6,lsl #5`; `0x4005C6D8 E592388C ldr r3,[r2,#0x88C]`; `0x4005C6DC E3530000 cmp r3,#0`; `0x4005C6EC E12FFF33 blx r3` with `r0 = r5` (id), `r1 = r4` (node).
* So the called slot is `0x40E4F12C + 0x20·k` where `k` is the caller-supplied record index. `k = 0` → `0x40E4F12C` and `k = 1` → `0x40E4F14C` are inside the window; the slot address stays inside the window for `k ≲ 1900` (`(0x40E5DF12-0x40E4F12C)/0x20`). Other fields of the same records, e.g. `+0x14988` → `0x40E63228`, are outside the window and therefore **out of F79 reach** (`uxth` caps the offset at 0xFFFF). The number of records the firmware actually allocates was not established, so the realistic `k` range is UNKNOWN.
* **Runtime context:** VFS/memory-node operations by index (allocate/find/free), not a boot-time table; the value in the slot is therefore the one installed by `FUN_4005BC7C` at init and is a fixed code address until overwritten.

### 4.3 Pointer slots whose *content* is dereferenced (DATA FLOW, not direct control transfer)

18 distinct window slots are read and then used as an address (`chases`, 921 dereference events). The significant ones:

| Slot | Offset | Derefs / functions | Writers (resolved) | What the dereference does |
|---|---|---|---|---|
| `0x40E4E564` | `+0x662` | 175 / 20 | `0x4004EACC str r0,[r7,#0x184]` (SD driver) | SD/FAT per-operation context pointer; fields written through it (`+0x28`, `+0x2C`, …) |
| `0x40E4E570` | `+0x66E` | 51 / 6 | `0x40051EBC` | FAT object base; `[+0]`, `[+0x1AA]`… |
| `0x40E4E574` | `+0x672` | 35 / 6 | `0x4005204C` | same family |
| `0x40E4E578` | `+0x676` | 35 / 7 | `0x400522D0` | same family |
| `0x40E4E8A0` | `+0x99E` | 16 / 3 | `0x40032B54`, `0x4005C590`, `0x4007C928` | VFS record-array head (linked list) |
| `0x40E4F118/11C/120` | `+0x1216…` | 2–16 / 3 | `0x4005B700`, `0x4005C71C` | VFS node pointers |
| `0x40E4E388/398` | `+0x486/+0x49A` | 5 / 3 (each) | — | camera/JPEG object pointers |

These do not branch through the slot, but a 16-byte write that changes one turns subsequent `ldr/str [slot]` into **attacker-chosen-address read/write** until the owner function re-installs it. Grade: **DATA FLOW** (the value reaches an address operand, but the consumer performs a data access, not a branch).

### 4.4 The COLDDATA record fields

Passive. The 247 referenced record addresses feed arithmetic, comparisons, logging and file saves; **no record field is used as an address base or branch target** in this census. The `0x1021/0x1022/0x1024/0x1027` fields the vendor ops write are all read back by normal code (`+0xC..+0x1F` barcode 48 reads, `+0x3E..+0x45` user ID, `+0xC4` language), so corruption is behaviourally visible but not a control transfer.

## 5. Composition assessment (F79 → control transfer)

### 5.1 Reach arithmetic

A `0x1027` "Write.." with `P1 = 0x10000 | off` writes 16 bytes to `[REC+off, REC+off+16)`. To cover a 4-byte slot at offset `O`, `off` may be any value in `[O-15, O]` (clamped at 0). Values are host-chosen; the copy is `memcpy(REC+uxth(P1), &P2, 0x10)` at `0x405CAD4C`+`0x405CAD54` with **no bound check** (T-214/T-215, unchanged).

| Target | Offset `O` | `off` values that hit it | Grade: reach |
|---|---|---|---|
| `0x40E4E3F4` callback | `0x4F2` | `0x4E3..0x4F2` | **DIRECT** |
| `0x40E4F12C + 0x20·k` | `0x122A..` | `0x121B..0x122A` (k=0) | **DIRECT** |
| `0x40E4E564` context ptr | `0x662` | `0x653..0x662` | **DIRECT** |
| record fields | `0x000..0x3FF` | `0x000..0x3FF` | **DIRECT** |
| any 16 B payload anywhere in window | any | any `0x0000..0xFFFF` | **DIRECT** (repeated commands fill the whole 64 KiB) |

### 5.2 Consumption

| Chain | Evidence | Grade |
|---|---|---|
| `[0x40E4E3F4]` → `blx r3/r12` at `0x4004EFC0`, `0x4004F948`, `0x4004FE54` | exact slot, register-local load→branch in one function, three independent sites | **DIRECT** (consumption) |
| `[0x40E4F12C + 0x20·k]` → `blx r3` at `0x4005C6EC` | exact base + constant offset `0x88C`, index `k` from the caller | **DIRECT** for the k the caller supplies; **INDIRECT TARGET RESOLVED** for the slot address; target value UNKNOWN |
| `[0x40E4E564]` → 175 data dereferences | slot content used as address base | **DATA FLOW** |
| record fields → no address/branch use | census | **UNKNOWN/inert** (scoped) |

### 5.3 End-to-end "host bytes execute"

**UNKNOWN.** The two necessary links are demonstrated (write reaches a pointer slot; the slot is branched to), but three links are missing:

1. **Execute permission of the window.** The window is BSS above the slice; the MMU/XN and cache state for `0x40E4Exxx` were not established here. If the region is XN, the composition is a crash, not execution. **This is the decisive missing link.**
2. **Call-path timing.** Whether the specific callback path (`0x4004EFC0` etc.) runs after a `0x1027` write and before the value is re-installed. The SD driver is active in the required configuration (SD mounted), but no path from a PTP command to the callback was traced.
3. **Payload address.** The host controls both the payload bytes (repeated writes anywhere in the window) and the pointer value, so the host can point the slot at its own payload; but whether that address is acceptable as a branch target (alignment/interworking bit, A32 vs Thumb) is UNKNOWN.

Additionally, the *value* currently in `0x40E4E3F4` at runtime is UNKNOWN (BSS initial value = whatever the installer wrote; not readable from the slice). A read-only `0x1027` dump would settle it (§8).

**Best alternative interpretation (and why the grade does not assume it away).** The slot may never be non-null in the PTP configuration: its only installer (`0x4004B8E0` via `0x400BC518`) could run only for a storage path that the USB-PTP personality never enters. Under that reading the 16-byte write corrupts a slot nothing calls, and the composition is inert. Nothing in this census rules it out: the installer's caller is a dispatcher whose runtime selection was not traced, and the slot's runtime value is UNKNOWN. That is exactly why the end-to-end claim is INCONCLUSIVE while the reach/consume facts are DIRECT.

## 6. Negative results (scoped)

* **N1 — Empty tail.** No instruction in the slice computes a *constant* address in `[0x40E4F158, 0x40E5DF12)` (60,858 B). Scope: literal-pool values within one window-length below the window, plus constant folding of `movw/movt/add/sub/and/orr/bic`; blind spots §2. This is **not** proof of inertness: the tail is reachable by *runtime-indexed* bases (the `0x40E4F12C + 0x20·k` array, `0x40E4E8A0 + 0x14988`, and `0x40E4E564 + field`), so a 16-byte write there may still hit a live structure.
* **N2 — No `ldr pc` / `mov pc` consumers.** Zero PC-loads or `mov/add pc` instructions with window provenance in the analysed set (only `blx`/`bx`). Block-transfer returns (`pop {…,pc}`) cannot take a window value because no window address is pushed in the analysed set.
* **N3 — No `0x40E4E3E8` readers.** The `"SD"` name pointer slot has twelve recorded stores and no read with a resolved base — the concrete demonstration of blind spot §2.1.
* **N4 — No record field used as control data** (scoped to the 247 referenced record addresses).
* **N5 — VFS `+0x14988` fields are out of reach.** `0x40E4E8A0 + 0x14988 = 0x40E63228` lies `0x5316` bytes above the window end; the `uxth` bound makes those function-pointer calls unreachable by F79 even though the same object starts inside the window.
* **N6 — False positive retired.** Three apparent `ldr pc` control transfers were `udiv` misinterpretations (§2); they are recorded here as a method control, not as candidates.

## 7. Corrections and context for other reports

| Report | Statement | T-216 note |
|---|---|---|
| T-215 §V7 | "the slice holds no initializer bytes … the boot contents cannot be read" | Confirmed; this report supplies the *consumers* the validator deferred. |
| T-211 S8 | "no other record stores in the reached set" | Scope extension, not a contradiction: stores into `+0xA/+0x3C/+0x68/+0x6A/+0x74` exist outside the depth-4 Clbt closure. |
| T-214 §1.5 | `0x1027` "writes 16 B at `REC + (0..0xFFFF)`" | Confirmed; quantify it here: 64 KiB of host-controlled bytes, and the region contains two branched-to function-pointer slots. |
| T-113 | `[0x40E4DF76]` (RawSaveMode) | Confirmed as a real halfword read/write field (30 R / 24 W in 28 functions). |

## 8. Single best next experiment

**Static (primary):** establish the **memory protection and cache attributes of `[0x40E00000, 0x40E60000)`** from the boot MMU/cache setup (page-table entries for this VA range, XN/AP bits, and any region attributes the APP installs). This decides whether the demonstrated pointer-slot composition is an execution path or a crash. It is pure static analysis of already-approved bytes, no device, and it is the last missing link for H12 on this lane.

**Live (secondary, needs its own approval, read-only):** the T-214 §9 step-5 probe plus one `0x1027` *Send* at `P1 = 0x4F0` returns `0x40E4E3F0..0x40E4E3FF`, i.e. the runtime values of the flag, the callback pointer and the second pointer — telling us which function is installed in the slot, without writing anything.

## 9. Claims

| ID | Claim | Grade |
|---|---|---|
| T216-1 | Census of constant-address consumers of the window: 1,458 (site, address, access-type) tuples, 425 addresses, 325 functions; per-address table reproducible | **PASS** (scoped, §2) |
| T216-2 | 60,858 B tail has no constant-address reference | **PASS** (negative, scoped); "inert" **INCONCLUSIVE** (N1) |
| T216-3 | `0x40E4E3F4` holds a function pointer installed by `0x4004B8E0` and branched to at 3 sites | **PASS**, DIRECT |
| T216-4 | `0x40E4F12C + 0x20·k` holds a VFS function pointer installed by `0x4005BE3C` and branched to at `0x4005C6EC` | **PASS**, DIRECT |
| T216-5 | F79 can overwrite either slot with an arbitrary 32-bit value | **PASS**, DIRECT (reach arithmetic, §5.1) |
| T216-6 | Eighteen window slots hold pointers that are dereferenced 35–175 times | **PASS**, DATA FLOW |
| T216-7 | No record field is consumed as an address or branch target | **PASS** (scoped to 247 addresses) |
| T216-8 | F79 composition yields execution of host-chosen bytes | **INCONCLUSIVE** — missing: XN/exec attribute, callback call path, payload address acceptance |
| T216-9 | Runtime value of `0x40E4E3F4` | **UNKNOWN** — BSS, not in image; read-only probe would resolve |

## 10. Reproduction

```
python3 -I scripts/disassembly/t216_window_map.py            # census + composition
python3 -I scripts/disassembly/t216_window_map.py --slots    # one line per referenced address + access sites
python3 -I scripts/disassembly/t216_window_map.py --full     # every distinct (site, addr, rw, size)
python3 -I scripts/disassembly/t216_window_map.py --check    # 15 self-checks, exit 0
```

Self-checks: CTL-1 branch target `0x405CA44C → 0x405CA4E4`; CTL-2/3/4 the `0x1027` write arm's literal `REC` and staging `0x413E3310`; CTL-5/6 window arithmetic (`0x10010`, record inside); CTL-7 the handler is an anchor; CTL-8 anchors are code; CTL-9 every access intersects the window; CTL-10 `udiv ≠ ldr`; CTL-11 the ten T-211 literal sites are anchors; CTL-12 `REC+0x74` read at `0x4051F770`; CTL-13 the callback trio; CTL-14 an address in the empty tail has no access; CTL-15 no data pointer is mislabelled as a code pointer.

Slice hash is verified on every run; a mismatch exits 2 before any analysis.
