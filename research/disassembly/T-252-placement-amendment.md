# T-252 — the Stage-1 placement amendment: the writer mapped, the layout re-laid-out

**Task:** T-252 (Linear `XHF-433`). **Status:** static, read-only, offline. **No live round is authorised by this task.** The lead owns canonical grades; this report proposes them.
**Script:** `python3 -I scripts/disassembly/t252_placement_amendment.py` → **50/50 checks PASS**, exit 0 (`--check` prints failures plus the summary). Script SHA-256 03067489e17607f2d61bba4bc17be79c26d2ef32ccd526afb3759b3b57f37312.
**Tool:** `tools/h12/sidc-payload.py` (amended `--memread`, Stage 1 only). Tool SHA-256 `95b762ef619c10b5202287b1dacacd4f732ed28e10dae040ccc3594e31fdf3c2`.
**Lineage suite:** `scripts/disassembly/t249_memory_read.py` (T-252 updates its three tool pins to record the supersession; the T-249 design checks are untouched) → **96/96 PASS**, SHA-256 `1529efe1a7e656e7d003866ccdf860a63114571f98a6d2c751a161d1863dad5d`.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified on every run). `VA = 0x40000000 + file offset` (**PROVISIONAL**).
**Index:** `research/tooling/firmware-2.00-app-index.json` SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (38.5 % of slice bytes, direct `BL`/`BLX(imm)` edges only).
**Evidence base:** the T-251 forensics (`research/captures/memread-stage1-forensics-2026-12-01.txt`, `memread-stage1-diff-2026-12-01.txt`, `memread-stage1-run-2026-12-01.log`), the T-249 design, the T-234/T-245/T-233 maps, the T-216 census.
**Bounds kept:** no device/USB/camera operation; no extraction; no write to `firmware/original/`; no Linear/Notion write; no `0x1025`, no `0x1021`–`0x1026`; no write below window offset `0x400`; every live stage remains a separate owner approval.

---

## 0. Answer in one paragraph

**Yes — the writer is mapped from the bytes, and a Stage-1 layout now exists in which every region is either live-proven or writer-mapped-safe.** The 11 bytes at `0x40E4EAB8` are written by `0x40034DE4 strb r3,[r2,#0x200]` inside `FUN_40034D48`, a node-name copy loop whose destination base is the status object returned by `FUN_4005C3B4` (`VFS+0x18` for state 1, `0x40E4ECE8` for state 2); `VFS+0x18+0x200 = 0x40E4EAB8` is exactly the observed address, and the source is the node's 16-byte short-name field at `[node+0x8c, node+0x9c)`, which bounds the write to **`[0x40E4EAB8, 0x40E4EAC8)`**. The writer is **not** on the unmount call graph: the FAT unmount calls pre-teardown then `FreeResource`, while the writer is a FAT/exFAT open/stat op reached from the resource/USB-event path; the string it copied is the `USBSTR.TXT` resource node's name. The write **ORDER relative to the FreeNode hook is therefore a task race, not a code order** — so the repair-write design (b) is invalid, and the layout must avoid the field. The one `FUN_4005C3B4` literal target, `0x40E4ECE8`, is the base of the second of **two 0x430-byte status objects** that exactly fill the old "gap" (`VFS+0x18 .. VFS+0x878`); its extent is `[0x40E4ECE8, 0x40E4F118)` (0x430 B), and its own `+0x200`/`+0x400` fields are further writer targets. The old T-249 output `[0x40E4ED00,0x40E4F100)` contains object 1's name field (`0x40E4EEE8`) and `+0x400` block (`0x40E4F0E8`) — it is **not** writer-safe. The amendment is a **Stage-1 shrink (mode 0 only) plus relocation**: a 372-byte image at `[0x40E4E900,0x40E4EAB0)` (27 blocks, ending 8 B below the writer; image ends 0x44 B below it) and the output at `[0x40E4EB00,0x40E4ECA0)` (26 blocks; 0x38 B above the writer, 0x48 B below the sentinel, clear of both objects' `+0x400` blocks). The new image is byte-identical from the hand encoder and clang, the T-216 census over the exact extents is clean, the four existing tool plans are byte-identical, and the stub round now **models the observed writer at the merged pop and PASSes**, while a mutation back to the old 0x280/40-block span fails at the post-merged-pop code check.

---

## 1. Grades

| Req | Check | Grade | One line |
|---|---|---|---|
| **W1** | The writer: instruction, destination base, extent, path, order | **PASS** (store/base/extent **DIRECT**; high-level trigger **PROVISIONAL**) | `0x40034DE4 strb r3,[r2,#0x200]` in `FUN_40034D48`; base = `FUN_4005C3B4` status object; source = `node+0x8c`, 16-byte field → `[0x40E4EAB8,0x40E4EAC8)`; the writer is a stat/getattr op, not the unmount; order is a task race. |
| **W2** | The `0x40E4ECE8` object | **PASS** (structural) | `FUN_4005C3B4`'s two returns are the bases of **two 0x430-byte status objects** at `VFS+0x18` and `VFS+0x448`, ending exactly at `VFS+0x878`. F69 = `[0x40E4ECE8,0x40E4F118)` = 0x430 B. |
| **W3** | The re-layout | **PASS** | Option (c): shrink to Stage 1 (mode 0, 372 B) + relocate the output. Code `[0x40E4E900,0x40E4EAB0)`; output `[0x40E4EB00,0x40E4ECA0)`; every region live-proven or writer-mapped-safe. (a) alone cannot hold 584 B in one safe span; (b) is invalid (W1.8). |
| **W4** | The A-checklist on the new layout | **PASS** | Census clean over the new extents (0 constant/chase/indirect/call-arg); A32 alignment; no stack/block-transfer; writes only `r0–r3/r12`; guarded first invocation; hand == clang byte for byte. |
| **W5** | The tool plan and stubs | **PASS** | New plan hash `57cd29a0…69408`; the four existing hashes byte-identical; the writer-modeling stub PASSes; the 0x280/40-block mutation fails rc 115; the 0x40E4ED00 output mutation is statically rejected. |
| **W6** | The contract amendment | **PASS** | The ANOMALY clause now names the CODE blocks, the output blocks and the writer field (NOTE). |

No W1–W6 FAIL. Residuals are scoped in §9.

---

## 2. W1 — the writer, from the bytes

### 2.1 The source string and its only literal user

A whole-slice scan for `b"USBSTR.TXT\x00"` finds exactly two occurrences:

* **`0x40BFEBEF`** (rodata) — the bare name, immediately after a log-format blob;
* **`0x40D736A6`** — the basename inside the 64-byte `.data` path buffer at `0x40D7369C`, whose static content is `"A:\RO_RES\USBSTR.TXT\0"`.

The only literal-pool word equal to `0x40BFEBEF` is at `0x405CBB9C`, loaded by `ldr r1,[pc,#0xc]` at `0x405CBB88` inside the 24-byte wrapper **`FUN_405CBB84`**:

```
405CBB84  E92D4008  push {r3,lr}
405CBB88  E59F100C  ldr  r1,=0x40BFEBEF   ; "USBSTR.TXT"
405CBB8C  E3A00050  mov  r0,#0x50         ; resource id 0x50
405CBB90  EBEE43BF  bl   0x4015CA94       ; path resolver + dispatch
405CBB94  E8BD4008  pop  {r3,lr}
405CBB98  EAFFFFEA  b    0x405CBB48
```

`FUN_4015CA94` canonicalises the path: for a bare name it prepends the table entry `0x40AFF16F` (`"A:\RO_RES\"`), then dispatches on `r0` via `ldrls pc,[pc,r3,lsl #2]` at `0x4015CB7C` (table base `0x4015CB84`). Resource `0x50` → entry `0x4015CCBC = 0x4015CDBC` → **`0x4018B960`**, which does `memcpy(0x40D7369C, sp+0x40, 0x40)`: it writes the canonical **path** to the `.data` buffer, **not** to `0x40E4EAB8`. This is the negative that matters: the wrapper's own copy is not the observed writer. The wrapper is called from 10 sites in the UI/USB/card handlers (including the card-event handler `0x404D665C` at `0x404D68AC` and `calibration_entry` `0x405DD4F0`), consistent with T-092's "reload USBSTR.TXT" mode-4 idiom.

### 2.2 The actual store: `FUN_40034D48`

The BSS writer is a **node-name copy** in `FUN_40034D48` (560 B, entry `0x40034D48`):

```
40034D48  E92D4070  push {r4,r5,r6,lr}
40034D4C  E1A05000  mov  r5,r0              ; device/record id
40034D50  E1A00820  lsr  r0,r0,#0x10
40034D54  E1A04001  mov  r4,r1              ; status object (FUN_4005C3B4's return)
40034D58  EB009C5C  bl   0x4005BED0         ; get the node
...
40034D94  E5953014  ldr  r3,[r5,#0x14]      ; node*
40034D98  E3530000  cmp  r3,#0
40034D9C  11A02004  movne r2,r4             ; dst = status base
40034DA0  13A01008  movne r1,#8
40034DA4  1A000010  bne  0x40034DEC
...
40034DC0  E353002E  cmp  r3,#0x2e           ; '.' handling
40034DC4  E5DC0087  ldrb r0,[ip,#0x87]
40034DC8  03A01010  moveq r1,#0x10
40034DCC  E1110000  tst  r1,r0
40034DD0  0A000003  beq  0x40034DE4
40034DD4  E353005A  cmp  r3,#0x5a
40034DD8  8A000001  bhi  0x40034DE4
40034DDC  E3530040  cmp  r3,#0x40
40034DE0  82833020  addhi r3,r3,#0x20        ; upper-case 8.3
40034DE4  E5C23200  strb r3,[r2,#0x200]     ; <<< THE STORE
40034DE8  E2822001  add  r2,r2,#1
40034DEC  E595C014  ldr  ip,[r5,#0x14]      ; node*
40034DF0  E0640002  rsb  r0,r4,r2            ; index
40034DF4  E08C3000  add  r3,ip,r0
40034DF8  E5D3308C  ldrb r3,[r3,#0x8c]      ; node->short_name[index]
40034DFC  E3530000  cmp  r3,#0
40034E00  1AFFFFEE  bne  0x40034DC0
40034E04  E0840000  add  r0,r4,r0
40034E08  E5C03200  strb r3,[r0,#0x200]     ; NUL terminator
```

* **Destination base:** `r4`, the status object. `FUN_4005C3B4` (`0x4005C3B4`) returns it: state 1 → `VFS+0x18` (`addeq r0,r4,#0x18` at `0x4005C418`), state 2 → the literal `0x40E4ECE8` at `0x4005C448`. `VFS+0x18+0x200 = 0x40E4EAB8` — **exactly the observed address**.
* **Source:** `node+0x8c`, the **short-name field** (the name-compare function `0x40064178` reads the same `+0x8c` field for lengths ≤ 0xf and a separate `+0x9c` field for long names). The field is 16 bytes (`+0x8c..+0x9b`); the loop terminates at the NUL, so the destination span is at most **`[0x40E4EAB8, 0x40E4EAC8)`** (16 bytes). The observed 11 bytes (`"USBSTR.TXT\0"`) are a prefix of that span.
* **Not a literal-derived address:** a whole-slice scan finds **no** literal or `movw/movt` value `0x40E4EAB8`, **no** `ADD/SUB #0x218`, and **no** `MOV #0x218`; the 87 VFS-literal sites never touch `+0x218`. That is why the T-216/T-236 constant-address census (correctly) reported the gap as "unowned": the write is a **pointer-argument write** — the destination is the returned status pointer, and the offset is the literal `#0x200` on the store. This is exactly the A4 blind spot, now mapped.
* **The other status-object fields this function writes** (important for the layout): a zero byte at `status+0` (`0x40034E0C`), the name at `+0x200..+0x210`, and `[+0x400, +0x42C)` (`0x40034E38..0x40034E70`: a `strd` at +0x420, `str` at +0x428, and a 16-byte `memcpy` to +0x406). The same function therefore maps three fields per object.

### 2.3 The call path and the trigger

`FUN_40034D48` has **12 direct `BL` call sites**, all in FAT/exFAT op-table entries:

| FS | ops-table base | slots (function) |
|---|---|---|
| FAT | `0x40D64F40` | +0x94 `0x4005A428`, +0x98 `0x40059D34`, +0x9C `0x40059C00`, +0xA8 `0x4005A8DC`, +0xB0 `0x40059F10`, +0xD4 `0x40059AB4` |
| exFAT | `0x40D65040` | +0x38 `0x4005ECD0` (**open**), +0x3C `0x4005E634`, +0x40 `0x4005E500`, +0x4C `0x4005F158`, +0x54 `0x4005E81C`, +0x78 `0x4005E3B4` |

Each caller first calls `FUN_4005C3B4` to obtain the status object and then `FUN_40034D48(device, status)`. The function fills the object with a node's name and metadata. The **exFAT open op itself** (`+0x38 = 0x4005ECD0`, the function that receives `(context, path, flags)`) calls the writer at `0x4005EE44`: the FS **open** copies the opened node's name into the status object. The observed bytes are the `USBSTR.TXT` resource node's short name, so the open/stat ran on that node (the resource load/`USB`-event path whose wrapper is §2.1). The status object was **object 0 (`VFS+0x18`, state 1)**; by the resource's home (A:\RO_RES) object 0 is the internal/AMPFS volume (**PROVISIONAL**; the state selector is a runtime device query at `0x4002A760`/`0x4002A790`).

**Order (the load-bearing negative).** The FAT unmount `0x40032E68` calls the FS pre-teardown `0x40062A4C` (`0x40032E8C`) and then `FreeResource 0x4005D1C0` (`0x40032ED8`); the writer is not on that call graph. The writer is reached from the FS op table by the resource/stat path, which runs on a different task/event (the card-out caused the USB session to drop and re-enumerate; the T-251 log records the reopen). **The string write and the `FreeNode` hook are not serialised by code order.** The T-251 observation (the string present at the post-merged-pop code read) only shows the writer ran before the host's post-pop read; it says nothing about before/after the hook invocation. Therefore the repair-write design (b) — "rewrite the known smashed words between the merged pop and the payload pop" — is **invalid**: the stat task can fire again between any repair and the payload pop.

---

## 3. W2 — the `0x40E4ECE8` object and the status-object table

`FUN_4005C3B4`'s two return values are not unrelated: they are the bases of **two consecutive status objects**:

| Object | Base | Extent | Writer fields |
|---|---|---|---|
| 0 | `VFS+0x18` = `0x40E4E8B8` | `[0x40E4E8B8, 0x40E4ECE8)` | `+0x0`, `+0x200..+0x210` (name), `+0x400..+0x42C` |
| 1 (F69) | `0x40E4ECE8` = `VFS+0x448` | `[0x40E4ECE8, 0x40E4F118)` | `+0x0`, `+0x200..+0x210` (`0x40E4EEE8`), `+0x400..+0x42C` (`0x40E4F0E8`) |

The geometry is fixed by three independent anchors:

* the state-1 return `0x4005C418 addeq r0,r4,#0x18` and the state-2 literal `0x40E4ECE8` at `0x4005C448`;
* the object size `0x40E4ECE8 - 0x40E4E8B8 = 0x430`;
* the table end: `0x40E4E8B8 + 2 × 0x430 = 0x40E4F118 = VFS+0x878`, exactly where the node-pool fields (`VFS+0x878..+0x8B4`) begin — and exactly the T-236 gap's upper bound.

**Correction to T-249.** T-249 called `0x40E4ECE8` "VFS+0x3E6". `0x40E4ECE8 - 0x40E4E8A0 = 0x448`, not `0x3E6`; the correct label is **VFS+0x448**. The T-249 design's *decision* (start the output at `0xED00`, 0x18 above this base) was still safe against the base itself, but it did not know the object size or the second object's fields.

**The F69 extent is therefore 0x430 B**, not "size unknown": `[0x40E4ECE8, 0x40E4F118)`. The T-249 output `[0x40E4ED00,0x40E4F100)` starts at object 1 + 0x18 and ends at object 1 + 0x418 — it contains object 1's name field (`0xEEE8`) and part of its `+0x400` block (`0xF0E8..0xF100`). Those are potential writer targets for an object-1 stat, so the old output region is **not writer-safe**.

---

## 4. W3 — the revised layout

### 4.1 Rejected options

* **(b) repair-write** — rejected: W1.8. The stat task can recur; there is no fixed pre/post-hook order to repair against.
* **(a) pure relocation of the 584-B payload** — rejected: no single writer-safe span holds 584 B. The exact writer-safe spans are `[0xEAC8,0xECB8)` (0x1F0) and `[0xEEF8,0xF0E8)` (0x1F0), plus the 4-B `[0xECE4,0xECE8)`. *(Second correction, 2026-12-01, after the validated T-255/T-256: the candidates `[0xE8B9,0xEAB8)` (0x1FF) and `[0xECE9,0xEEE8)` (0x1FF), listed as safe above and earlier, are INSIDE the two status objects' 0x200-B long-name buffers — the long-name `strcpy` at `0x40034E20..0x40034E28` fills `[obj+0, obj+0x200)` for names that pass the `node+0x30` gate — and are NOT writer-safe; the first correction per T-253 §7.4 (the `[0xECE4,0xEEE8)` (0x204) reading included the object-1 `+0x0` byte) stands; the conclusion — no single span holds 584 B — is unchanged and now stronger: the largest safe span is 0x1F0.)* A two-chunk split is possible but is a larger change than Stage 1 needs.
* **(c) shrink to Stage 1 (mode 0) + relocate the output** — **chosen**. Stage 1 is the immediate round; modes 1/2 are separate future stages and can later use `[0xEAC8,0xECB8)` (writer-safe) when they are designed.

### 4.2 The chosen geometry

| Region | VA extent | Window offsets | Size | Proof |
|---|---|---|---|---|
| Code (27 install blocks) | `[0x40E4E900, 0x40E4EAB0)` | `[0x09FE, 0x0BAE)` | 0x1B0 = 432 B | T-245 code + T-251 diff (whole image intact below 0xEAB8); ends 8 B below the writer |
| Image (93 words) | `[0x40E4E900, 0x40E4EA74)` | `[0x09FE, 0x0B72)` | 372 B | image end 0x44 B below the writer |
| Output (26 read blocks) | `[0x40E4EB00, 0x40E4ECA0)` | `[0x0BFE, 0x0D9E)` | 0x1A0 = 416 B | T-245 live-proven output; 0x38 B above the writer, 0x48 B below the sentinel |
| Request header | `OUT+0x00 .. OUT+0x3C` | `[0x0BFE, 0x0C3A)` | 0x3C B | inside the output |
| Counter | `OUT+0x20` = `0x40E4EB20` | `0x0C1E` | 4 B | inside the live-proven output |
| Data | `OUT+0x40` = `0x40E4EB40` | `[0x0C3E, 0x0D9E)` | 0x160 = 352 B | inside the output; Stage 1 uses 60 B |
| Sentinel read | `0x40E4ECE8` | `0x0DE6` | 16 B | object 1 base, read at P0/P4 only |

**Margins.** Code end → writer start: 8 B. Image end → writer: 0x44 B. Writer end → output start: 0x38 B. Output end → object 1 name field: 0x248 B. Output end → sentinel: 0x48 B. Output end → object 0 `+0x400` block (`0xECB8`): 0x18 B (outside). All are non-overlapping.

**The writer field as a hard edge.** `[0x40E4EAB8, 0x40E4EAC8)` is mapped, not guessed: the store is `#0x200` on a 16-byte source field. A future image may pass *through* the field only if it is split around it; this Stage-1 image stays entirely below it.

---

## 5. W4 — the A-checklist on the new layout

| Check | Result | Evidence |
|---|---|---|
| Placement inside the gap, outside the record | **PASS** | code `[0xE900,0xEAB0)`, output `[0xEB00,0xECA0)`, both ≥ `0x400` and ≤ `0x40E4F118` (output ends 0x48 below the sentinel) |
| 16-B block alignment | **PASS** | 27 code blocks, 26 output blocks; `A % 16 == 0`, `OUT % 16 == 0` |
| Data capacity | **PASS** | data 0x160 B; Stage 1 uses 0x3C B (15 words) |
| T-216 census over the exact extents | **PASS** | **0** constant-address accesses, **0** slot chases, **0** indirect targets, **0** call arguments in `[0xE900,0xECA0)`; positive controls (hook slot `0x40E4F130`, free head `0x40E4F11C`) still seen; the five `computed` entries are the record-table loads at `0x4005BF70/0x4005C028/0x4005D34C` (true `VFS+0x14800+0x15C+8k`) |
| Literal targets | **PASS** | the gap's only literal targets are `0x40E4E8B8` and `0x40E4ECE8`; neither is in the code or output extents; the writer's target `0x40E4EAB8` has **no** literal pointer |
| A32 alignment / mode | **PASS** | all words in the A32 image; `ldr pc,[pc,#0]` tail with bit 0 = 0 |
| Clobbers | **PASS** | no stack/block-transfer instruction; the image writes only `r0–r3/r12`; `r4–r11/sp/lr` untouched; `r0/r1` saved at `+0x18/+0x1C` and restored before the tail |
| Re-entrancy | **PASS** | the counter guard (`SEED1 = 0x5A5A0001`) lets only the first invocation act; every invocation increments and tails |
| Dual encoder | **PASS** | hand encoder == `clang -target armv7-none-eabi` byte for byte; new image SHA-256 `10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542` |
| Mutations | **PASS** | the tool's `--check-image --memread` passes (literal/branch/tail checks); the T-252 stub mutations fail as designed (§6) |

**Scope of the negatives:** the census resolves constant addresses and a bounded provenance dataflow; it cannot see pointer-argument writes (the very class of this writer), computed bases outside the recorded folds, Thumb-only code, or another boot stage. The live P0/P1 double-reads of the exact extents remain the operational guard; the writer field is now a *named*, exact edge rather than a census assumption.

---

## 6. W5 — the tool plan and the stub scenarios

### 6.1 New plan

`python3 -I tools/h12/sidc-payload.py --plan --memread` now prints the amended round:

* 27 code blocks at `[0x09FE, 0x0BAE)`, 26 output blocks at `[0x0BFE, 0x0D9E)`, data at `+0x40`;
* state/result reads at `0xC16`, `0xC26`, `0xC36`; sentinel at `0x0DE6` (`0x40E4ECE8`);
* request `mode 0`, args 0, check `0x5A5A5A5A`, counter seed `0x5A5A0000`;
* 57 write commands (27 code + 26 output + 2 hook installs + 2 restores);
* stage 2/3 are refused with a clear message (this image implements mode 0 only).

**New plan SHA-256:** `57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408`.

**The four existing outputs are byte-identical:**

| CLI | SHA-256 |
|---|---|
| `--plan` | `649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300` |
| `--plan --merged` | `b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a` |
| `--plan --readout` | `48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074` |
| `--check-image` | `a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157` |

### 6.2 The writer-modeling stub

The T-252 script drives the real `_round_body_memread` against a fake camera whose **merged-pop unmount writes the observed 11 bytes at window offset 0xBB6** (`VA 0x40E4EAB8`):

* **PASS** — rc 0; the post-merged-pop code check reads the 27 blocks and sees the image intact; the writer words land outside the checked span.
* **Mutation A** — restore the T-249 code span `0x280` / 40 blocks: the same round **fails rc 115** at the post-merged-pop code check (the writer is inside block 27 of the checked span). This is the "round that failed live now passes in stub, and the mitigation removal fails" requirement.
* **Mutation B** — the old `OUT=0x40E4ED00` is statically rejected: object 1's name field `0x40E4EEE8` and `+0x400` block `0x40E4F0E8` lie inside `[0x40E4ED00,0x40E4F100)`.

### 6.3 Suites

`tests/t240-reseat-resilience.py` 17/17, `tests/t241-merged-round.py` 22/22, `tests/t242-merged-validation.py` 16/16, `tests/t246-readout-round.py` 32/32, `tests/t247-readout-validation.py` 104/104 — all PASS. The T-249 suite is 96/96 with its three tool pins updated to record the T-252 supersession (its design checks are untouched); the T-252 suite is 50/50.

---

## 7. W6 — the contract amendment

The Stage-1 pre-declared ANOMALY clause gains the code and the writer:

> **ANOMALY** also includes any change to the payload **CODE** at the merged pop: the 27 code blocks `[0x40E4E900,0x40E4EAB0)` and the 26 output blocks `[0x40E4EB00,0x40E4ECA0)` must both read back byte-identical. A change confined to the 16-byte writer field `[0x40E4EAB8,0x40E4EAC8)` is a **NOTE** (the FS stat work-buffer write, mapped in W1), not an ANOMALY, because it lies outside both protected regions.

The rest of the contract is unchanged: PASS = counter = seed+n (n ≥ 1), `RES_STATE=1`, `RES_MAGIC`, `RES_COUNT=15`, `RES_SUM` = the checksum of the 15 captured words, CPSR mode 0x1F; INCONCLUSIVE = the payload ran but the result block is empty; FAIL = hang/crash; ANOMALY = an inconsistency outside the NOTE.

---

## 8. Stage 1 — the amended round (for the owner proposal; not authorised here)

One live round, one owner approval. Request mode 0, args 0, check `0x5A5A5A5A`, seed `0x5A5A0000`.

* **P0** baseline: hook family, heads, code/output stability double-reads, COLDDATA tail, sentinel block `0xDE6`.
* **P1**: write the 27 code blocks + 26 output blocks; verify by read-back.
* **P2**: merged pop under `0x40002740` (heads move; counter stays the seed; `RES_STATE` 0; code and output unchanged).
* **P3**: install the payload at `0x40E4E900`; owner card-out; the payload runs once per freed node; read `0xC16` (SAVE_R0/R1/COUNTER/STATE), `0xC26` (COUNT/SUM/MAGIC/ARG0), `0xC36` (ARG1/FLAGS/DATA0/DATA1) and the 26-block sweep; restore, verify, reseat.
* **P4**: final state/hook/heads/tail/sentinel.

Expected values are the same as T-249 §9; the read is the evidence.

---

## 9. Residuals and scoped negatives

1. **The high-level trigger is PROVISIONAL.** The store, the base derivation, the source field and the extent are DIRECT. The exact op slot (stat vs getattr vs readdir) that calls `FUN_40034D48` on the USBSTR.TXT node is inferred from the 12 op-table callers and the observed name; the device/state selector (`0x4002A760/0x4002A790`) is runtime. The layout does **not** depend on the trigger: it avoids the whole field.
2. **The 16-byte bound is from the node field, not the loop.** The loop has no explicit bound; the source is the 16-byte `+0x8c` field and terminates at a NUL. A corrupted node name without a NUL could run past `+0x8c` into `+0x9c`; the design keeps 8 B of margin below the field and the live P0/P1 guard detects a change. A future probe could confirm the field width by reading a node's `+0x8c..+0x9b`.
3. **Other writers of the status objects** are not exhaustively mapped: the census found no constant-address access to `+0x200`/`+0x400`, but a pointer-argument writer other than `FUN_40034D48` cannot be excluded. The objects' *other* fields are not protected by this layout (they are outside the used extents).
4. **Census blind spots** remain as stated in T-216/T-245: indirect dispatch, computed bases, Thumb, the 61.5 % unindexed bytes, other boot stages.
5. **The T-249 image (584 B) is not installable under this amendment.** Modes 1/2 require a separate image/layout (a two-chunk placement in `[0xEAC8,0xECB8)` and `[0xEEF8,0xF0E8)` is the natural next design). This is a deliberate Stage-1 scope reduction, not a loss of the T-249 design.
6. **The t249 suite edit is a supersession pin**, not a re-grade: its design checks still run on the T-249 image; only its three tool pins now record the T-252 image and plan hash.

---

## 10. Reproduction

```sh
python3 -I scripts/disassembly/t252_placement_amendment.py          # full report, 50 checks
python3 -I scripts/disassembly/t252_placement_amendment.py --check  # failures + summary
python3 -I tools/h12/sidc-payload.py --check-image --memread
python3 -I tools/h12/sidc-payload.py --plan --memread
python3 -I scripts/disassembly/t249_memory_read.py --check          # 96/96 (supersession pins)
```

The T-252 script imports `xhalf` (hash-pinned slice), `t216_window_map` (the census) and `t249_memory_read` (the A32 encoder/assembler); it fails closed on the slice hash/size. Two runs are byte-identical.

---

## 11. Single best next experiment

**Run the independent validation of this amendment (the standing gate), then re-propose Stage 1 (mode 0) with the 372-B image at `[0x40E4E900,0x40E4EAB0)` and the output at `[0x40E4EB00,0x40E4ECA0)`.** The validator should re-derive the writer store (`0x40034DE4`), the two-object geometry (`0x430`), the writer extent (`[0xEAB8,0xEAC8)`) and the new image/plan hashes from the bytes; the stub's writer-modeling round is the regression test. If validation passes, the fresh owner approval request is the Stage-1 round in §8 — nothing in this report authorises a live round.

---

## 12. Corrections applied (2026-12-01, lead)

Per T-253 §8 A3 (recorded in F70), applied after the owner-relayed external review: the suite count in the header, §6.3 and §10 now reads **50/50 / 50 checks** — the script's own output was always the authority and its bytes are untouched (SHA-256 `03067489e17607f2d61bba4bc17be79c26d2ef32ccd526afb3759b3b57f37312`; all five plan hashes unchanged) — and the §4.1 span precision follows T-253 §7.4: the exact safe spans there are `[0xECE4,0xECE8)` (4 B) + `[0xECE9,0xEEE8)` (0x1FF), not `[0xECE4,0xEEE8)` (0x204); the rejected-option conclusion (no single span holds 584 B) is unchanged. No grade changes. F70's A1 (the `FUN_4005C3B4` state-3 path also returns `VFS+0x18`) and A2 (the scoped `#0x218` claims replacing the whole-slice phrasing) remain recorded in the F70 ledger as the canonical wording amendments; they are not back-edited into §2.2 here.

**Second correction (2026-12-01, lead, after the T-256 validation):** T-253 A3's "no layout impact" judgement for the long-name copy is OVERTURNED (T-255, validated by T-256 — the copy fills object 0's name buffer, which contains the whole Stage-1 code span; 72-char reach on exFAT; the FAT leg downgraded to UNKNOWN), and the §4.1 span list is corrected again: the `[0xE8B9,0xEAB8)` (0x1FF) and `[0xECE9,0xEEE8)` (0x1FF) candidates are inside the objects' long-name buffers and not writer-safe; the exact safe spans are `[0xEAC8,0xECB8)` and `[0xEEF8,0xF0E8)` (0x1F0 each) plus the 4-B `[0xECE4,0xECE8)`. Canonical record: Failure F71; reports: T-255 (commit `3499f64`) and T-256 (commit `03ac6a2`); the applied mitigation: `--memread-b` at commit `31961eb`. This report's own W1–W7 conclusions are otherwise unchanged.
