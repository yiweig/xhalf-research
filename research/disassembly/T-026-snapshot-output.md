# T-026 — Still-snapshot request → writer → file API: connected path

**Task:** T-026 (2026-11-11). **Scope:** read-only static analysis of the already-extracted 2.00
main app. No extraction, execution/emulation, device work, firmware writes, original reads, or
config changes. REA/Ghidra was opened for this task and closed at the end; no snapshot database
was written.

**Input (hash re-verified before analysis):**
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B,
SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`.

`VA = 0x40000000 + f` (PROVISIONAL strong link/virtual base), `orig = 0x8FE3D20 + f`; physical
load address UNKNOWN. No execution is observed anywhere below.

**REA/Ghidra settings (recorded).** REA MCP workflow `rea-workflow` v1 → **Ghidra 12.1.4**;
`format: raw-binary`, `architecture: arm`, `language_id: ARM:LE:32:v7`, `entry_point 0x40000000`,
`BinaryLoader`, default analyzer preset; one segment `ram` `[0x40000000,0x40E38400)`, 29,031
procedures. Provider limitations recorded: headerless raw mapping, counts are defined-string/
discovered-function counts, and re-import discards session annotations (not used). Key evidence IDs
(inspectable in this task's REA evidence): `ev_f5ecf66e…` request pseudocode,
`ev_b336c943…` writer pseudocode, `ev_751695ff…` caller-C pseudocode, `ev_6c282883…` open,
`ev_942f29f3…` write, `ev_0eedc5b6…` close, `ev_1d3fa690…` object getter,
`ev_6421579c…` +0x17C setter, `ev_66106f04…` writer mode helper, `ev_13484e7d…` EXIF/flush task
submission, `ev_86494efc…`/`ev_bc2d27bb…` buffer/length getters. Target closed (`close_binary`
result `null`; no snapshot).

---

## 1. Claims

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T026-1** | Input matches the recorded hash; read-only scope observed | **PASS** | CONFIRMED |
| **T026-2** | Caller boundaries: `0x4053E9E4` ∈ `FUN_4053E898 [0x4053E898,0x4053EA44)` (Ghidra-confirmed); `0x4015D230` ∈ candidate `[0x4015D1B0,0x4015D244)`; `0x4030A100` ∈ candidate `[0x4030A0C0,0x4030A13C)` (coherent prologue/epilogue, no interposed epilogue; no direct caller) | **PASS** (C) / **PROVISIONAL** (A,B) | CONFIRMED / PROVISIONAL |
| **T026-3** | `FUN_4053E898` (a validated caller) reaches `0x4016B0C4` at `0x4053E9E4`, which calls `0x40169F14` at `0x4016B1DC` | **PASS** | CONFIRMED |
| **T026-4** | `0x40169F14` calls a file **open** `0x4001019C` at `0x40169F74`, a **write** `0x40010330` at `0x4016AF18`, and a **close** `0x40010294` at `0x4016AF24` | **PASS** | CONFIRMED |
| **T026-5** | `0x40010330` is write-shaped (returns the byte count and compares it with the requested length); `0x40010294` is close-shaped; `0x4001019C` maps flags and calls `0x4002ED9C(name, flags)` | **PASS** | CONFIRMED (behaviour) / PROVISIONAL (exact API name) |
| **T026-6** | File name data flow: caller C `param_5` → request `param_4` → writer `param_4` → open `r0`; if NULL, request derives a name from the runtime buffer `[[0x4016B280]] = 0x40F2B558` | **PASS** | CONFIRMED (instruction) / PROVISIONAL (default-name content) |
| **T026-7** | Write source/length: `write(fd, [[0x40F82094]+0xC8], [[0x40F82094]+0xC4])` via `0x401A0EB4`/`0x401A0EC4`; fd from `[sp+0x24]` (the open result) | **PASS** | CONFIRMED |
| **T026-8** | `[obj+0x17C]` callback slot: object table `0x40B02154` → obj0 `0x40E817F4` → slot `0x40E81970`; field-indexed setter `0x401AD970(id, 12, value)` stores `+0x17C` at `0x401ADA54`; the call is non-NULL-guarded and passes four zeros | **PASS** (mechanism) | CONFIRMED (slot mechanism) / UNKNOWN (setter caller and target value) |
| **T026-9** | A connected path from one validated caller to `0x4016B0C4 → 0x40169F14 →` **open/write/close** exists, using real file-API callees rather than debug names | **PASS** | CONFIRMED |
| **T026-10** | The written buffer is the encoded JPEG bitstream and no async path exists | **FAIL / INCONCLUSIVE** | UNKNOWN — see §6 alternates |
| **T026-11** | `0x401AD970` has no direct `BL` caller (bounded one-pass census); the two Ghidra-gap callers have no `BL` caller | **PASS** | CONFIRMED (bounded) |

No RAW/UI/burst capability is inferred. The `"save i %d maxZNUm %d"` string identifies a save loop
only; it is not evidence of a user-visible feature.

---

## 2. The three direct callers of `0x4016B0C4`

| Caller site | Function / body | Evidence (exact) | What it passes | Purpose (grade) |
|---|---|---|---|---|
| **`0x4053E9E4`** | `FUN_4053E898`, Ghidra body `[0x4053E898,0x4053EA44)` (428 B) | `0x4053E9E4 EB F0 B1 B6` → `0x4016B0C4`; pseudo `ev_751695ff…`; 8 direct `BL` callers (`0x40410E04,0x404B81BC,0x404BA514,0x4052AFAC,0x4059AB10,0x405ECABC,0x4067E960,0x4067EB10`) in large app functions | `r0=&local` (struct `+0 = src`, `+0x1c`/`+0x20` copied in), `r1=param_3`, `r2=param_4`, `r3=param_5` (**filename**), stack `= 8` | **snapshot output dispatcher**: `param_1[6]==0x401` → raw write via the *same* open/write/close (`FUN_4001019c(...,4,0)`→`FUN_40010330`→`FUN_40010294`); otherwise → JPEG request. **PROVISIONAL (strong)** |
| **`0x4015D230`** | candidate `[0x4015D1B0,0x4015D244)`, 0x94 B; prologue `E92D4030` at `0x4015D1B0`, epilogue `E8BD8030` at `0x4015D240` | `0x4015D230 EB 00 37 A3` → `0x4016B0C4`; no epilogue between; previous word `EA003D47` (`b`, prior function tail); **no direct `BL` caller** | builds descriptor at `sp+8`: `+0=src(r0)`, `+4=align32(r1)`, `+8=align2(r2)`, `+0x14=0`, `+0x18=0`, `+0x1c=r1`, `+0x20=r2`; `r1=r4` (4th arg), `r2=ip` (7th), `r3=[sp+0x3c]`, stack `=8` | small frame-descriptor wrapper around the writer; entry is indirect/task-table. **PROVISIONAL** |
| **`0x4030A100`** | candidate `[0x4030A0C0,0x4030A13C)`, 0x7C B; prologue `E92D4073` at `0x4030A0C0`, epilogue `E8BD807C` at `0x4030A138` | `0x4030A100 EB F9 83 EF` → `0x4016B0C4`; preceding `0x4030A0E4` loads `0x40B52E96 ">>>>…save i %d maxZNUm %d"`; waits for `[0x4136CD30+0x3C4]==1`; **no direct `BL` caller** | `r0 = r5 + index*32` (per-frame descriptor), `r1=[r5+0x3C8]`, `r2=[r5+0x3CC]`, `r3=0` (NULL → default name), stack `= r6` (flags unknown) | multi-frame **save loop** around the writer. **PROVISIONAL** |

Caller A/B boundaries are **not** proven by a call target: Ghidra has no procedure there. The
boundary evidence is the coherent prologue/epilogue pair, the absence of any epilogue between the
prologue and the call site, and the preceding word being a prior-function tail/pool. Treated as
candidates, not confirmed entries.

---

## 3. `0x4016B0C4` — request function (`FUN_4016b0c4`, body `[0x4016B0C4,0x4016B280)`, 444 B)

Ghidra signature: `int FUN_4016b0c4(int param_1, int param_2, int param_3, char *param_4, int param_5)`.

```
0x4016B0C4  E92D45F0  push {r4,r5,r6,r7,r8,sl,lr}
0x4016B0C8  E2536000  subs r6,r3,#0            ; r6 = param_4 (filename)
...
0x4016B0E8  1A000026  bne  0x4016B188          ; param_4 != 0 -> skip callback, call writer
; param_4 == 0 (default-name path) only:
0x4016B110  E590C17C  ldr  ip,[r0,#0x17C]      ; ip = [obj0+0x17C]
0x4016B114  E35C0000  cmp  ip,#0
0x4016B118  0A000004  beq  ...
0x4016B11C  E1A00006  mov  r0,r6               ; r6 = 0 here
0x4016B120  E1A01006  mov  r1,r6
0x4016B124  E1A02006  mov  r2,r6
0x4016B128  E1A03006  mov  r3,r6
0x4016B12C  E12FFF3C  blx  ip                    ; non-NULL-guarded callback(0,0,0,0)
...
0x4016B188  ...       iVar1 = FUN_40169f14(param_1,param_2,param_3,param_4,param_5,0)
0x4016B1DC  EBFFFB4C  bl   0x40169F14
```

Consequence: the callback is **skipped when a filename is supplied** (caller C and explicit-name
users); it runs only on the default-name path (e.g. caller B with `param_4 = 0`).

* `param_1` struct (cross-checked from callers A and C): `+0x00` source/descriptor pointer,
  `+0x1c` width, `+0x20` height; caller A additionally stores aligned width/height at `+0x04/+0x08`.
* `param_2`, `param_3`: the caller's frame arguments (width/height-shaped in caller C; caller A
  passes its 4th/7th args).
* `param_4`: **output filename** `char *`. Non-NULL is passed straight to the writer and then to
  open. NULL triggers basename derivation from the runtime buffer pointed to by
  `[0x4016B280] = 0x40F2B558` (BSS; no static string): it scans backwards for `'\\'` or `'/'`,
  temporarily terminates, and copies the tail into a 68-byte stack buffer.
* `param_5`: flags. Bit 0 = caller already has an fd (skip open); bit 1 = caller supplies the
  destination buffer via the writer's 6th arg (NULL here); `8` is the value used by callers A and C
  (bits 0/1 clear → open and allocate). Caller B's value is `r6`, not resolved.

Failure path: if open returns 0, the writer logs with the filename and returns 1; the request
returns that value.

---

## 4. `0x40169F14` — writer (`FUN_40169f14`, body `[0x40169F14,0x4016B078)`, 4,452 B)

Module context (strings, not proof): logs `"store_action.c"` (`0x40B09757` via `[0x4016AF34]`), and
calls an EXIF/flush routine from `"exif_parseAPPn.c"` (`0x40B10E7E`) that creates a task named
`"DIQ_FLSUH_SEM"` (`0x40B10EC1`).

### 4.1 Open

```
0x40169F6C  E1A00008  mov  r0,r8          ; r8 = param_4 = filename
0x40169F70  E3A01004  mov  r1,#4          ; write/create flag set
0x40169F74  EBFA9888  bl   0x4001019C
0x40169F78  E3500000  cmp  r0,#0
0x40169F80  E58D0024  str  r0,[sp,#0x24]  ; fd
; failure: log(filename), return 1
```

`FUN_4001019C` decodes the flag word and calls `FUN_4002ED9C(name, flags)` (evidence
`ev_6c282883…`); flag 4 sets the internal write bit (`uVar4 |= 8`). It is a VFS-style open, not
established as a POSIX `open`.

### 4.2 Buffer setup (before encoding)

```
0x4016A324 / 0x4016A370 ...   uVar4 = align32([obj0+0xa8]); uVar17 = align2([obj0+0xac])
0x40169F38  EB00B859  bl 0x401980A4       ; mode/state helper: returns 3 or 0
0x4016A370  ...       bl 0x40198164(1,W,H,0)   ; allocate YUV buffer
0x4016A73C  ...       bl 0x4000CDF0(dst,0,H*W*2) ; memset
```

`0x401980A4` returns a mode/state (3 or 0) from `[0x40198104+4]` and a flag at
`[0x40198108+0x14]`; it selects one of two encode-size paths (evidence `ev_66106f04…`). Extents:
aligned width `(W+0x1F)&~0x1F`, aligned height `(H+1)&~1`, YUV clear length `alignedW*alignedH*2`.
`0x40198164` computes `2*(FUN_40198110(W,H)+0x20)` for the `param_1=1` path and allocates through a
function pointer (`ev_7738d649…`).

### 4.3 Write and close

```
0x4016AF00  EB00D7EF  bl   0x401A0EC4     ; length = [[0x40F82094]+0xC4]
0x4016AF04  E1A04000  mov  r4,r0
0x4016AF08  EB00D7E9  bl   0x401A0EB4     ; buffer = [[0x40F82094]+0xC8]
0x4016AF0C  E1A02004  mov  r2,r4          ; r2 = length
0x4016AF10  E1A01000  mov  r1,r0          ; r1 = buffer
0x4016AF14  E59D0024  ldr  r0,[sp,#0x24]  ; r0 = fd from the open
0x4016AF18  EBFA9504  bl   0x40010330     ; write(fd, buffer, length)
0x4016AF1C  ...
0x4016AF24  EBFA94DA  bl   0x40010294     ; close(fd)
```

* `FUN_401A0EB4` = `return *(u32*)(0x40F82094 + 0xC8)`; `FUN_401A0EC4` = `return *(u32*)(0x40F82094 + 0xC4)`
  (both evidence IDs above). `0x40F82094` is BSS beyond the image end, so the *contents* are
  runtime values; the addresses are static.
* `FUN_40010330(fd, buf, len, caller)` calls `FUN_4002F878` (the actual transfer) and compares the
  returned count with `param_3` (len), logging a mismatch at line `0x33d`; this is write behaviour,
  confirmed by the byte-count comparison (`ev_942f29f3…`).
* `FUN_40010294` calls `FUN_4002F49C` and logs on error (`ev_0eedc5b6…`): close behaviour.
* The fd used by write/close is the one stored by open at `0x40169F80`; the write/close block is
  executed only when this function opened the file (`[sp+0x38] != 0`).

### 4.4 Async/EXIF side path (alternative, not the proven write)

At `0x4016B010` the writer calls `0x401A0C98(1, buffer, size)`; that routine creates a task named
`"DIQ_FLSUH_SEM"` via `0x40036440` and is attributed by its log string to `"exif_parseAPPn.c"`
(`ev_13484e7d…`). It may flush/append EXIF data or defer output. This is a real side path; it does
**not** replace the in-function open/write/close above.

---

## 5. `[obj+0x17C]` callback — origin and guards

* Object table: pointer variable at `0x4012C7D4` holds **`0x40B02154`**; entries are BSS object
  pointers with stride `0x2A8`: `[0]=0x40E817F4`, `[1]=0x40E81A9C`, `[2]=0x40E81D44`, …
* `FUN_4012C7C8(id)` returns `*(u32*)(0x40B02154 + id*4)` (`ev_1d3fa690…`). The request calls it
  with id 0, so the object is `0x40E817F4` and the slot is **`0x40E81970`** (BSS; not file-backed).
* Setter: `FUN_401AD970(id, field_index, value)` switches on `field_index` and writes
  `obj+0x140/0x148/0x14C/0x154/0x15C/0x160/0x164/0x168/0x16C/0x170/0x174/0x178/[0x17C]/…`.
  Index 12 → `0x401ADA54 E580417C str r4,[r0,#0x17C]` (`ev_6421579c…`). This is a **generic
  field setter**, not a dedicated callback registry.
* `FUN_401AD970` has **no direct `BL` caller** (bounded census, n=0), so both the setter caller and
  the stored target are runtime/indirect. The request only guards non-NULL:
  `if (*(code**)(obj+0x17C) != 0) (*(code**)(obj+0x17C))(0,0,0,0)` at `0x4016B12C`.
  The callback block is on the `param_4 == 0` (default-name) path only; an explicit filename
  branches over it at `0x4016B0E8`.
* Do not confuse this with `0x40164538 E588417C str r4,[r8,#0x17C]`; `r8 = [0x40164578] = 0x40F1373C`,
  a different (aggregate statistics) object.

**Target value: UNKNOWN.** No static store of a code address to the slot can be attributed without
resolving the indirect caller of `0x401AD970` with index 12.

---

## 6. Edge ledger

| # | Edge | Class | Evidence |
|---|---|---|---|
| 1 | `FUN_4053E898` → `0x4016B0C4` | **DIRECT** | `0x4053E9E4 EB F0 B1 B6` (BL), target computed |
| 2 | `[0x4015D1B0,0x4015D244)` → `0x4016B0C4` | **DIRECT** (boundary PROVISIONAL) | `0x4015D230 EB 00 37 A3`; prologue/epilogue pair |
| 3 | `[0x4030A0C0,0x4030A13C)` → `0x4016B0C4` | **DIRECT** (boundary PROVISIONAL) | `0x4030A100 EB F9 83 EF`; prologue/epilogue pair |
| 4 | `0x4016B0C4` → `0x40169F14` | **DIRECT** | `0x4016B1DC EB FF FB 4C` |
| 5 | caller C `param_5` → request `param_4` → writer `param_4` → open `r0` | **DATA FLOW** | pseudo `ev_751695ff…`, `ev_f5ecf66e…`, `0x40169F6C/70/74` |
| 6 | caller A/B descriptor (`+0`, `+0x1c`, `+0x20`) → request/writer | **DATA FLOW** | `0x4015D1F0–0x4015D228`; pseudo `ev_751695ff…` |
| 7 | writer → open `0x4001019C` | **DIRECT** | `0x40169F74 EB FA 98 88`; `ev_6c282883…` |
| 8 | writer → write `0x40010330` | **DIRECT** | `0x4016AF18 EB FA 95 04`; `ev_942f29f3…` |
| 9 | writer → close `0x40010294` | **DIRECT** | `0x4016AF24 EB FA 94 DA`; `ev_0eedc5b6…` |
| 10 | fd `[sp+0x24]` → write/close `r0` | **DATA FLOW** | `0x40169F80` store; `0x4016AF14`/`0x4016AF24` loads |
| 11 | `[[0x40F82094]+0xC8]`/`+0xC4` → write `r1`/`r2` | **DATA FLOW** | `0x4016AF00/08/0C/10`; getters |
| 12 | writer → mode helper `0x401980A4` | **DIRECT** | `0x40169F38 EB 00 B8 59`; `ev_66106f04…` |
| 13 | writer → EXIF/flush task `0x401A0C98` | **DIRECT** | `0x4016B010`; `ev_13484e7d…` |
| 14 | id 0 → object `0x40E817F4` → slot `0x40E81970` | **INDIRECT RESOLVED** | table `0x40B02154`, getter `ev_1d3fa690…` |
| 15 | field setter index 12 → `+0x17C` | **INDIRECT RESOLVED** (mechanism) | `0x401ADA54`; setter has no `BL` caller |
| 16 | setter caller / callback target value | **UNKNOWN** | no direct caller; slot runtime-populated |
| 17 | write buffer = encoded JPEG bitstream | **UNKNOWN** | buffer globals are BSS; encode fill not traced |
| 18 | caller A/B execution as task entries | **UNKNOWN** | indirect dispatch; no `BL` caller |

**Success condition met:** a validated caller (`FUN_4053E898`, Ghidra boundary) reaches the request
and the writer, and the writer performs file **open → write → close** using real API callees, with
the filename and fd shown to flow into them. No debug-name evidence is needed for this edge.

---

## 7. Negative scope, alternatives, limits

* **Execution/ordering is not observed.** The chain is static; no claim that the camera takes it.
* **Encoder identity is not needed here and is not re-derived.** The writer's calls to `0x4016D074`
  are size-estimation helpers (`W*H*200`-shaped), not proven encoders. `jpgEncode`/table consumer is
  left to T-027.
* **Alternate output path:** the `exif_parseAPPn.c` / `DIQ_FLSUH_SEM` task submission at
  `0x4016B010` may perform deferred EXIF/flush work. The synchronous open/write/close is
  instruction-proven, but which of the two actually writes the final image bytes is not.
* **Buffer identity:** the write reads a runtime global, so the bitstream is not shown to be the
  JPEG output of a specific encoder; only that an opened file receives a buffer of a given length.
* **Caller A/B boundaries** are candidates (Ghidra gaps). Caller B's `param_5` (`r6`) and the
  `0x4136CD30` state object are not resolved.
* **API names** (`open/write/close`) are behavioural labels from call shape and byte-count checks;
  the wrappers are VFS-level functions, not proven POSIX.
* **Base:** all VAs inherit the provisional `0x40000000` mapping; original offsets are
  `0x8FE3D20 + f`. Physical mapping remains UNKNOWN.
* No original `FPUPDATE.DAT` read, extraction, execution, emulation, or writes; no shared files or
  historical reports were edited.

---

## 8. Proposed summary wording for the lead (not applied)

> **21. Snapshot writer reaches real file open/write/close (T-026).** In the 2.00 main app
> (SHA-256 `80350bd2…`), the validated caller `FUN_4053E898` (`[0x4053E898,0x4053EA44)`) calls the
> snapshot request `0x4016B0C4` at `0x4053E9E4`; the request calls the writer `0x40169F14` at
> `0x4016B1DC`. The writer opens `param_4` (filename) with flag 4 via **`0x4001019C`** at
> `0x40169F74`, stores the fd at `[sp+0x24]`, later loads buffer/length from
> `[[0x40F82094]+0xC8]`/`[[0x40F82094]+0xC4]` (getters `0x401A0EB4`/`0x401A0EC4`), and calls
> **`0x40010330`** (write; returns count, compares with length) at `0x4016AF18` and **`0x40010294`**
> (close) at `0x4016AF24`. `0x40010330`/`0x40010294` are behaviourally write/close; `0x4001019C`
> is a flag-mapping VFS open. Filename flow caller C `param_5` → request `param_4` → open `r0` is
> demonstrated; NULL selects a default name from the runtime buffer `[0x4016B280]=0x40F2B558`.
> Other callers: `[0x4015D1B0,0x4015D244)` builds a frame descriptor; `[0x4030A0C0,0x4030A13C)` is
> a multi-frame save loop (`0x40B52E96 "save i %d maxZNUm %d"`); both have no direct caller
> (indirect). `[obj+0x17C]` is a generic field (object table `0x40B02154` → `0x40E817F4`, slot
> `0x40E81970`) set via the field setter `0x401AD970(...,12,...)` at `0x401ADA54`; the setter has
> no direct `BL` caller, so the target value is UNKNOWN; the call is non-NULL-guarded with four
> zero arguments (`0x4016B12C`). **Not established:** that the written buffer is the encoded JPEG,
> which async path wins, caller A/B execution, or camera behaviour.

---

## 9. T-027 handoff questions (do not start here)

1. **`0x40D73350` consumer:** decode the mixed record format (3/4-word records, `0xFFFFFFFE`
   terminator, `0x4016D110` at `0x40D733A8`) and find the code that reads `[obj+0xD4]`; decide
   whether `0x4016D110` is dispatched by the `"JPG_BK"` queue/message path. Cite the consumer
   instruction, not the table words alone.
2. **Callback slot:** who calls `0x401AD970(id, 12, value)`? Recover the setter caller (indirect,
   so look for calls through the object table `0x40B02154` or function pointers) and the target
   function; state its role (flush/sync/other) and whether it can modify the buffer before write.
3. **Output buffer provenance:** trace the stores to `[0x40F82094+0xC8]`/`+0xC4` and decide
   whether the write at `0x4016AF18` sends the JPEG bitstream, the YUV buffer, or an EXIF-modified
   stream; include the `DIQ_FLSUH_SEM` task (`0x401A0C98`).
4. **Caller A/B entries:** identify who invokes `[0x4015D1B0,0x4015D244)` and
   `[0x4030A0C0,0x4030A13C)` (task/table), and whether caller B's `param_5=r6` includes bit 0/1
   (fd/buffer reuse) — this changes whether the open path is always taken.

---

## 10. Reproduction

```
python3 scripts/disassembly/t026_verify.py     # 25/25 assertions passed, exit 0
```

Script SHA-256: `9f7d4b1f3f8a6fde2f45a7d9b788b01f4923df26f0812abb272e6d8a4ea68411`.
It re-hashes the input, recomputes every quoted `BL` target, checks the request/writer/caller
prologue words, the object-table/slot values, the getter globals and the bounded setter-caller
census. Tools actually used: REA → Ghidra 12.1.4 (`ARM:LE:32:v7`, raw binary, entry `0x40000000`,
`[0x40000000,0x40E38400)`, 29,031 procedures) and Python 3.14.6/Capstone 5.0.7 for the local
instruction checks. The REA target was closed; no snapshot or database was written.
