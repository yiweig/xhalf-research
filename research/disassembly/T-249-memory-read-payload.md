# T-249 — The memory-read payload: CP15 snapshot, the runtime L1 table, bounded reads

**Task:** T-249 (Linear `XHF-429`). **Status:** static, read-only, offline; **no live round is authorised by this task**. Nothing here is a promotion; the lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t249_memory_read.py` → **96/96 checks PASS**, exit 0 (exit 1 = a self-check failed; exit 2 = slice/index/dependency). `--check` prints failures plus the summary; `--no-clang` skips the second encoder; `--print-words` prints the image. Two runs are byte-identical. Script SHA-256 `fc79ff0d9a18e976d57fd06e84536e0d3faa0e453bb6f3b39c20673bd9b97135`.
**Tool:** `tools/h12/sidc-payload.py --memread [--stage 1|2|3] [--l1-start N --l1-count N] [--src A --len N]` (`--plan`/`--check-image` dry-run; `--run` still refuses without `--i-understand-this-is-owner-gated`). Tool SHA-256 `00690becf6357e8867c535ee2933ffff59915d49a31b40d24f646405c70907da`.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified every run). `VA = 0x40000000 + file offset` (**PROVISIONAL**).
**Index:** `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (38.5 % of slice bytes, direct `BL`/`BLX(imm)` edges only).
**Image (T-249):** 146 words / 584 B, entry `0x40E4E900`, SHA-256 **`a6808ef2f73e39a4127351668f4e0d44df22e51f3a4f569ba6b4a44f83c0ff4f`**, hand encoder == clang byte for byte.
**Inputs:** the T-249 brief; T-236 (payload placement + A-checklist), T-241 (merged recipe `0x40002740`), T-245/T-246 (`--readout`), T-238/T-242/T-247 (validations), T-234 (the +0x890 contract), T-216/T-217 (window census), T-218 (in-image mapping rule), T-226/T-227 (TRE=0 semantics), F62–F67.
**Bounds kept:** no device/USB/camera operation; no extraction; no test-suite edit; no write to `firmware/original/`; no Linear/Notion write; no `0x1025`, no `0x1021`–`0x1026`, no write below window offset `0x400`. Every live stage is a separate owner approval.

---

## 0. Answer in one paragraph

Yes — a static design exists for all three stages, and **Stage 1 is ready for an owner proposal**. The key Phase-A result is that the hook context is **PL1 (System mode 0x1F)** on two independent lines: the ThreadX Cortex-A7/GNU G5.7.5.2 thread frame builder writes the initial CPSR `0x1F` into every thread frame, and the VFS lock that FreeNode takes resolves statically to `0x4005AC20 → … → 0x40079D74`, whose very first instruction after saving flags is `cpsid i` (UNDEFINED in User mode); the F83/F84/F85 live rounds completed the unmount, so that lock call returned and the instruction executed. The 1a/1b split is therefore **not required**, though it remains designable. The payload is a 584-byte A32 image at the T-236 placement (`0x40E4E900`) with a host-written request block: mode 0 dumps CPSR + MIDR/MPIDR/CTR/CLIDR/SCTLR/ACTLR/TTBR0/TTBR1/TTBCR/DACR/PRRR/NMRR/VBAR/CONTEXTIDR, mode 1 dumps a host-chosen run of L1 entries, mode 2 copies a bounded host-chosen VA range; only the first invocation does the request, and every invocation increments the counter and tail-branches to the installed hook. Two mechanical corrections matter: **the reachable reset-path builder maps L1[0] and L1[0x3F0] to L2 page tables, not identity sections**, so the brief's "PA `0xB34`" is the call **VA** `0xB34`, which the builder aliases to **PA `0x3F000B34`**; and the extended output region reaches a firmware literal target at **VFS+0x3E6 (`0x40E4ECE8`, returned by `FUN_4005c3b4`)**, so the output starts at `0x40E4ED00`, 0x18 B above it. The T-216 census over the exact extents is clean (0 constant accesses/chases/indirects/call-args), the image is dual-encoded, the four existing tool plans are byte-identical, and the stub round passes for modes 0 and 2 and classifies n=0 as INCONCLUSIVE. Stage 2's first round must read L1[0] and **stop** if it is a page table (a later L2 stage is then required before any read of `0xB34`).

---

## 1. Grades

| Req | Check | Grade | One line |
|---|---|---|---|
| **A1** | Mode at hook time | **PASS** | ThreadX thread CPSR = `0x1F` (System, PL1) in the frame builder; the live VFS lock path executes `cpsid i` at `0x40079D80`; no immediate MSR selects User mode. 1a/1b split unnecessary. |
| **A2** | Privilege/side effects of every dump instruction | **PASS** | 14 `MRC p15` reads + `MRS APSR`, all PL1-only, read-only, side-effect-free; no CP15 write, no cache/TLB/barrier op, no MMIO; Capstone and clang agree on every word. |
| **A3** | Guard, re-entrancy, AAPCS, tail | **PASS** | Counter-guarded first invocation; `r0/r1` saved/restored, `r4–r11/sp/lr` untouched, no stack; balanced by construction and by simulation for n = 0,1,2,3,12; tail unchanged. |
| **A4** | Output capacity + census | **PASS** (scoped) | Code `[0x40E4E900,0x40E4EB80)` 40 blocks; output `[0x40E4ED00,0x40E4F100)` 64 blocks, data 0x3C0 B, chunk 0x380 B; census clean over the exact extents; the only gap literal targets are VFS+0x18 and VFS+0x3E6, both outside the used spans. |
| **A5** | Safe-to-read rule + table-base proof | **PASS** (rule) / **CONDITIONAL** (table base) | Written predicate (section, domain 0, PL1-read, Normal, not MMIO); decoder with positive/negative controls; TTBR0→`0x3F004000`; the builder's L1/L2 chains are re-derived; Stage 2 stops if the runtime L1[0] is a page table or the base is unproven. |
| **A6** | Dual encoder, hashes, tool mode | **PASS** | Hand == clang; image SHA `a6808ef2…`; `--memread` dry-run + stub round; the default/merged/readout/check-image hashes are unchanged. |

No FAIL. A4's residue is the T-216 census's blind spots (pointer-argument writes, computed bases, unindexed code, another boot stage); A5's residue is the chip-rev gate on the partial builder and the Boot-ROM table's unknown content.

---

## 2. Corrections to the brief (mechanical, from the bytes)

### 2.1 "PA `0xB34`" is the call **VA**; the builder aliases it to PA `0x3F000B34`

The brief calls F64's I-cache service "PA `0xB34`". The APP path copies `0x674` bytes from `0x40E37C00` to **VA `0x3F000000`** (`0x400005F4–0x40000608`) and then executes `blx 0xB34` (`0x40000634/3C`) — a **virtual** address. The reachable reset-path builder `0x400010A0` sets:

* `L1[0] = 0x3F006001` → page table at PA `0x3F006000`, whose entries 0–15 are `0x3F005615`: **large pages**, base `0x3F000000`;
* `L1[0x3F0] = 0x3F006401` → page table at PA `0x3F006400`, whose entries 0–15 are `0x3F005415`: large pages, base `0x3F000000`.

So VA `0x00000000..0x0000FFFF` and VA `0x3F000000..0x3F00FFFF` are **aliases of PA `0x3F000000..0x3F00FFFF`**, and **VA `0xB34` → PA `0x3F000B34`** under that builder. The copied blob is exactly what the `blx` enters. The brief's phrase should be read as "the service entered at VA `0xB34`"; the physical target is `0x3F000B34` (conditional on the builder, §5.4).

### 2.2 The extended output region would have covered a live literal target at VFS+0x3E6

`FUN_4005c3b4` (`0x4005C3B4`, 14 direct callers) returns the literal **`0x40E4ECE8` = VFS+0x3E6** when an internal status is 2 (`ldr r0,[pc,#8]` at `0x4005C438`, literal at `0x4005C448`). T-245's output ended at `0x40E4ECA0`, 0x48 B below it; the naive T-249 extension to `0x40E4F100` would have included it. The design therefore starts the output at **`0x40E4ED00`** (64-byte line above the sentinel, 0x18 B clear), reads the sentinel block at P0 and P4, and reports a change as a NOTE (FS activity, not ours). The whole-gap literal scan finds exactly two targets: VFS+0x18 (`0x40E4E8B8`) and VFS+0x3E6 (`0x40E4ECE8`); the code (`0x40E4E900`) and output (`0x40E4ED00`) avoid both.

### 2.3 The "table base is identity-mapped" premise is a page-table chain, not a section

T-218's `0x3F015406` section descriptor belongs to the **complete** builder that is dead in-slice. The **reachable** partial builder writes page tables (§5.4). The Stage-2 consequence is explicit: L1[0] will be a **page-table** descriptor, and a later L2 read is required before the `0xB34` bytes can be reached. T-245's `D2` scoped note remains: the census cannot see pointer-argument writes.

---

## 3. A1 — the processor mode at the hook is PL1

### 3.1 Static: the ThreadX thread frame carries CPSR `0x1F`

The image carries `Copyright (c) 1996-2015 Express Logic Inc. * ThreadX Cortex-A7/GNU Version G5.7.5.2 SN: 41` at `0x40D5DC5C`. The indexed `thread_initial_frame_builder` (`0x40049DE4`, caller `0x4001F908`, the tx_thread_create-shaped init) ends its frame build with:

```
40049E10  E3A0301F  mov  r3, #0x1f          ; initial CPSR: System mode, PL1
40049E14  E92C000C  stmdb ip!, {r2, r3}     ; LR = 0, CPSR = 0x1F
40049E18  E580C008  str  ip, [r0, #8]       ; saved SP
```

CPSR `0x1F` = System mode (privileged, User register bank), T=0 (A32), A/I/F=0. The port's exception/context paths restore that saved CPSR (`msr spsr_fsxc, ip` at `0x400019B4`/`0x40001AFC`; `msr cpsr_fsxc, r5` at `0x40001B08`), and the IRQ entry maps an interrupted User mode (0x10) to System (0x1F) for the save (`and r3,spsr,#0x1f; cmp r3,#0x10; moveq r3,#0x1f` at `0x400002F4–0x2FC`). Threads created through this builder start in System mode and stay there unless a thread explicitly changes mode.

### 3.2 Live-proven: the VFS lock executes `cpsid i`

FreeNode takes the VFS lock through the function pointer at `[VFS+0x14994]` (`ldr r3,[r7,#0x14994]; blx r3` at `0x4005C4DC–E4`). The pointer is written by the interface dispatcher at `0x40032F0C`: case 7 stores its `r1` into VFS+`0x14994`, case 8 into VFS+`0x14998`; the caller `0x4005B5F0` passes **`0x4005AC20`** for case 7 and **`0x4002DBA0`** for case 8. The lock path is:

```
0x4005AC20  bl 0x400216E8 ; tail 0x4002DB24
0x4002DB24  bl 0x400593BC
0x400593BC  tail 0x40079D74
0x40079D78  mov r3,r0
0x40079D7C  mrs r2, apsr
0x40079D80  cpsid i           ; UNDEFINED in User mode
...
0x40079E10  msr cpsr_c, r2
```

F83/F84/F85 completed the card-out unmount (the counter moved, the free-list walk closed, the camera stayed healthy), so the lock call returned and `cpsid i` executed on the boot core. Under DDI0406C, `CPS` is available only in privileged modes; in User mode it is UNDEFINED. Therefore the hook context is **PL1**.

### 3.3 Scoped negative: no immediate MSR selects User mode

Scanning every word inside an indexed function extent plus the low vector/context region for immediate `msr cpsr_…, #imm` yields exactly `{0x13, 0x92, 0x93, 0x9F}` — SVC/IRQ-mode constants; **no 0x10**. This is scoped: a register-form `msr cpsr_c, rX` with a runtime 0x10 would not be seen, but no such producer is known, and §3.1/§3.2 do not depend on it.

**A1 = PASS.** The 1a/1b split is not required. As a fallback it remains designable: `mrs r2, cpsr` (APSR) is legal in every mode, and the payload could stop before the `mrc` set if `(CPSR & 0x1F) == 0x10` — the current payload does not implement that split because A1 is positive.

---

## 4. A2 — privilege requirement and side-effect freedom

The dump block is 15 reads in a fixed order:

| # | Register | Instruction | PL1? | Side effects |
|---|---|---|---|---|
| 0 | CPSR | `mrs r2, cpsr` (`0xE10F2000`) | legal in all modes | none |
| 1 | MIDR | `mrc p15,0,r2,c0,c0,0` (`EE102F10`) | yes | none (read-only) |
| 2 | MPIDR | `mrc p15,0,r2,c0,c0,5` (`EE102FB0`) | yes | none |
| 3 | CTR | `mrc p15,0,r2,c0,c0,1` (`EE102F30`) | yes | none |
| 4 | CLIDR | `mrc p15,1,r2,c0,c0,1` (`EE302F30`) | yes | none |
| 5 | SCTLR | `mrc p15,0,r2,c1,c0,0` (`EE112F10`) | yes | none |
| 6 | ACTLR | `mrc p15,0,r2,c1,c0,1` (`EE112F30`) | yes | none |
| 7 | TTBR0 | `mrc p15,0,r2,c2,c0,0` (`EE122F10`) | yes | none |
| 8 | TTBR1 | `mrc p15,0,r2,c2,c0,1` (`EE122F30`) | yes | none |
| 9 | TTBCR | `mrc p15,0,r2,c2,c0,2` (`EE122F50`) | yes | none |
| 10 | DACR | `mrc p15,0,r2,c3,c0,0` (`EE132F10`) | yes | none |
| 11 | PRRR | `mrc p15,0,r2,c10,c2,0` (`EE1A2F12`) | yes | none |
| 12 | NMRR | `mrc p15,0,r2,c10,c2,1` (`EE1A2F32`) | yes | none |
| 13 | VBAR | `mrc p15,0,r2,c12,c0,0` (`EE1C2F10`) | yes | none |
| 14 | CONTEXTIDR | `mrc p15,0,r2,c13,c0,1` (`EE1D2F30`) | yes | none |

* No `MRC` has a write side effect; none requires a preceding `CSSELR` write. `CCSIDR` (which would need one) is deliberately not read.
* The image contains **no** `MCR` (0 CP15 writes), no `CPS`, `WFI/WFE`, `DSB/DMB/ISB`, `CLREX` or cache/TLB maintenance.
* The Stage-1 path touches only the output block: every store is `[r12,#imm]`, every load is `[r12,#imm]` or a PC literal; no MMIO.
* Capstone independently decodes all 15 words with the intended operands; clang assembles the same mnemonics to the same words.

**A2 = PASS.**

---

## 5. A3 — the payload: guard, registers, tail

### 5.1 Layout and registers

Entry `A = 0x40E4E900`; `r12 = OUT = 0x40E4ED00`. The first three instructions save the hook's arguments (`str r0,[r12,#0x18]; str r1,[r12,#0x1C]`) before any use of `r0/r1`; the tail reloads them. Only `r0–r3` and `r12` are written. There is **no stack instruction**, no write to `r4–r11`, `sp` or `lr`; `len(disasm) == 146` and the instruction classes are enumerated by the script.

```
entry:
  ldr r12, =OUT
  str r0, [r12,#0x18] ; str r1, [r12,#0x1c]
  ldr r3,[r12,#0x20] ; add r3,#1 ; str r3,[r12,#0x20]
  ldr r2,=0x5A5A0001 ; cmp r3,r2 ; bne tail        ; FIRST invocation only
  ; request validation: magic, mode<=2, checksum(mode+arg0+arg1+arg2+SALT)
  ; dispatch: mode 0 = CP15 dump; 1 = L1 run; 2 = bounded copy
finish:
  ; checksum DATA[0..count) ; RES_MAGIC="READ" ; RES_STATE=1
tail:
  ldr r0,[r12,#0x18] ; ldr r1,[r12,#0x1c]
  ldr pc,[pc,#0] ; nop ; .word 0x4005B90C
```

### 5.2 Request/response protocol (all offsets inside OUT, 0x40-byte header)

| Off | Field | Written by | Meaning |
|---|---|---|---|
| `0x00` | REQ_MAGIC | host | `0x52455100` ("REQ\0") |
| `0x04` | REQ_MODE | host | 0 = CP15, 1 = L1, 2 = copy |
| `0x08` | ARG0 | host | table VA (mode 1) / source VA (mode 2) |
| `0x0C` | ARG1 | host | entry count (mode 1, ≤ 64) / bytes (mode 2, ≤ 0x380) |
| `0x10` | ARG2 | host | 0 |
| `0x14` | REQ_CHECK | host | `(mode+arg0+arg1+arg2+0x5A5A5A5A) & 0xFFFFFFFF` |
| `0x18/0x1C` | SAVE_R0/R1 | payload | the hook's arguments |
| `0x20` | COUNTER | host seed, payload ++ | `0x5A5A0000 + n` |
| `0x24` | RES_STATE | payload | 0 = none, 1 = done, `0xE0` bad request, `0xE1` bad args |
| `0x28` | RES_COUNT | payload | words captured |
| `0x2C` | RES_SUM | payload | 32-bit sum over the captured words |
| `0x30` | RES_MAGIC | payload | `0x52454144` ("READ") |
| `0x34/0x38` | RES_ARG0/1 | payload | echoes |
| `0x40` | DATA | payload | the capture |

The payload validates the magic, the mode bound and the checksum **before any read**; a failed validation writes only `RES_STATE` and tails. It never reads or writes outside `OUT` except the host-chosen mode-1/2 source address (which is the whole point of those stages).

### 5.3 Guard and re-entrancy

Invocation *i*: counter ← seed+i. Only i = 1 proceeds past the guard; i > 1 tails after the counter update. The result block is therefore from the first invocation and is not rewritten. Everything is re-loaded from the output block or literals per invocation, so there is no carried register state. The script simulates n = 0, 1, 2, 3, 12 with the real instruction subset and asserts `counter = seed + n`, `RES_STATE = 1` iff n ≥ 1, the count/sum/data, and that the saved `r0/r1` are the arguments at the tail.

### 5.4 The tail into the installed hook

`ldr pc,[pc,#0]` reads the literal `0x4005B90C` (bit 0 = 0, A32). `lr` still holds `0x4005C52C`, `r0 = rec`, `r1 = node`, `sp` and `r4–r11` are untouched, so the installed hook's `bx lr` returns to FreeNode exactly as before. The one caller that demands exactly 1 (`0x40064F3C`) sees the installed hook's own return value.

**A3 = PASS.**

---

## 6. A4 — placement, capacity and the census

| Item | Value |
|---|---|
| Gap (T-216/T-238) | `[0x40E4E8B4, 0x40E4F118)` = `[0x9B2,0x1216)` |
| Code | `[0x40E4E900, 0x40E4EB80)` = `[0x9FE,0xC7E)` = 640 B = **40** × 16-B blocks |
| Output | `[0x40E4ED00, 0x40E4F100)` = `[0xDFE,0x11FE)` = 1024 B = **64** × 16-B blocks |
| Data | `OUT+0x40 … OUT+0x400` = **0x3C0 = 960 B** (240 words) |
| Mode-2 chunk | **0x380 B** (224 words), leaving 0x40 B margin |
| Mode-1 cap | **64** entries (256 B) |
| Record | `[0x40E4DF02, 0x40E4E302)` — untouched (no offset < 0x400) |
| Pool | `0x40E4F158` — output ends 0x58 B before it |

The `0x1027` reads are 16 B at `OUT_OFF + 16i`; `OUT_VA` is 16-B aligned and the extent ends at `0x40E4F100`. The exact-extent census (T-216 `WindowMap`, re-run in the script) reports **0** constant-address accesses, **0** slot-content chases, **0** indirect targets and **0** call arguments in the extent, while the positive controls (the hook slot `0x40E4F130` and the free head `0x40E4F11C`) are still seen and the gap is reproduced. The five `computed` entries whose folded base lands in the extent are the record-table loads at `0x40E631FC + 8k` (same sites as T-245). An independent aligned-literal scan of the whole slice over the gap finds exactly two literal targets — **VFS+0x18 (`0x40E4E8B8`, site `0x4005C488`) and VFS+0x3E6 (`0x40E4ECE8`, site `0x4005C448`)** — and asserts that neither lies in the code or the output extent.

**Residual (scoped):** the census resolves constant addresses and a bounded provenance dataflow; it cannot see pointer-argument writes, branches'actual paths, computed bases outside the recorded folds, Thumb-only code, or another boot stage. The live P0/P1 double-reads of the exact extents are the operational guard.

**A4 = PASS (scoped).**

---

## 7. A5 — the safe-to-read rule and the table base

### 7.1 The predicate (written, ordered, falsifiable)

A word at VA *v* may be read only if all of the following hold, in this order:

1. **The table is the one we think it is.** Stage 1 returned `TTBR0 & 0xFFFFE000 == 0x3F004000` and `TTBCR.N == 1` (2048 entries). Otherwise **stop** — no Stage 2/3.
2. **The table base VA is proven mapped.** `0x3F004000` lies in the 1 MiB section `0x3F0`; §7.4 shows the reachable builder's L1/L2 chain makes `VA 0x3F000000..0x3F00FFFF ↔ PA 0x3F000000..0x3F00FFFF`. If the chip-rev gate skipped the builder, the Boot-ROM table is unknown; Stage 1's TTBR0/TTBCR plus the image's own execution from `0x400xxxxx` and its `0x3F0xxxxx` data accesses are the positive evidence, and Stage 2's first read (L1[0]) is the test.
3. **The L1 entry is a section** (bits[1:0] = `10`) — or, for a **page-table** entry (`01`), Stage 2 stops and the L2 read becomes a separate stage. A fault (`00`) or reserved (`11`) stops.
4. **Domain 0.** `DACR = 1` makes only domain 0 a client; a descriptor whose domain (bits[8:5]) ≠ 0 is an access fault.
5. **PL1-readable.** AP[1:0] (bits[11:10]) ≠ `00`.
6. **Normal memory.** With `SCTLR.TRE = 0` (Stage 1) the descriptor's TEX[2:0]/C/B are authoritative (T-226, Table B3-10, TRE=0): reject `TEX=000 C=0 B=0` (Strongly-ordered) and `(TEX,C,B) ∈ {(000,0,1),(001,0,1),(010,0,0),(010,0,1)}` (Device); `TEX[2]=1` is the Normal 1BB row.
7. **Not MMIO by the T-024/board maps.** The low 64 KB alias and the `0x3F0` SRAM are the intended targets; peripheral windows are excluded regardless of descriptor.

If any check fails, the stage does not run. The payload itself cannot test mapping (it would fault); the **host** applies the rule between rounds and writes the approved addresses into the next request block.

### 7.2 The descriptor decoder, with controls

The script implements section, L1 page-table and L2 large-page decoders and asserts:

* `0x40E15406` → section, base `0x40E`, domain 0, AP `001` (PL1 RW), `XN=0`, TEX `101`/C=0/B=1 → **Normal** (T-226);
* `0x3F015406` → section `0x3F0`, same attributes;
* descriptor `0` → fault; `…001` at L1 → page table; `0x3F000406` → Device; `0x3F000402` → Strongly-ordered;
* a page-table descriptor read at L2 would be invalid; the decoder is level-aware (`0x3F005615` is a **large page at L2**, base `0x3F000000`, not a page table).

### 7.3 The `0x40E` slot (T218-9)

The in-image rule that reaches index `0x40E` gives `0x40E15406`: section, base `0x40E` (identity), XN=0, AP=001, TEX=101/C=0/B=1 → Normal if TRE=0. The **runtime** value at PA `0x3F005038` is what Stage 2 reads. If it equals this template, T218-9 is answered and the descriptor's XN/AP/type are as predicted; if it differs, the difference is the finding (and the XN/AP/memory-type labels must follow the runtime word, not the template).

### 7.4 The table-base chain, re-derived

The reachable reset path (`0x40001184–0x400011A4`) calls the partial builder `0x400010A0` only when the chip-rev byte `[0x10000100]` is 0. The builder:

```
0x400010A4  E3051615  movw r1,#0x5615
0x400010A8..BC        store 0x3F005615 to PA 0x3F006000..0x3F00603C   ; 16 large pages
0x400010CC..D4        zero PA 0x3F006040..0x3F0063FC
0x400010D8  E59F3054  ldr r3,[pc,#0x54] = 0x3F004000
0x400010DC  E59F2054  ldr r2,[pc,#0x54] = 0x3F006001
0x400010E0  E59F1054  ldr r1,[pc,#0x54] = 0x3F005415
0x400010E4  E5832000  str r2,[r3]            ; L1[0]    = 0x3F006001
0x400010EC..100       store 0x3F005415 to PA 0x3F006400..0x3F00643C   ; 16 large pages
0x40001120  E59F300C  ldr r3,[pc,#0xc] = 0x3F004000
0x40001124  E5832FC0  str r2,[r3,#0xfc0]       ; L1[0x3F0] = 0x3F006401
```

* `L1[0] = 0x3F006001` → L2 at PA `0x3F006000`, entries `0x3F005615` (large page, base `0x3F000000`, TEX=101/C=0/B=1, domain 0, PL1 RW, Normal) → VA `0x00000000..0x0000FFFF` → PA `0x3F000000..0x3F00FFFF`.
* `L1[0x3F0] = 0x3F006401` → L2 at PA `0x3F006400`, entries `0x3F005415` → VA `0x3F000000..0x3F00FFFF` → PA `0x3F000000..0x3F00FFFF`.

**Conditional premise:** if the chip-rev byte is nonzero, the builder is skipped and the pre-existing Boot-ROM table (not in the held bytes) is used. The running image proves section `0x400` and the `0x3F0` data window are mapped, but not their exact descriptors. Stage 1's TTBR0/TTBCR confirm the table identity; Stage 2's first read (L1[0]) distinguishes page-table from section and either confirms the alias chain or stops the plan.

**A5 = PASS (rule/decoder) with the table-base proof CONDITIONAL on the builder-or-Boot-ROM premise, stated and gated by Stage 1/2.**

---

## 8. A6 — encoding, hashes and the tool

### 8.1 Two independent encoders

The hand encoder resolves every label/literal itself; the clang source (`-target armv7-none-eabi`) spells the same mnemonics and is required to produce a byte-identical `.text`. All 146 words match; the CP15 words match the firmware's own MPIDR read (`0xEE101FB0` with `r1`) and the section's Capstone decode. Deliberate mutations are caught: a wrong CP15 selector, the guard branch removed (the second invocation re-validates and returns `0xE0`), the chunk bound changed, the request-checksum compare removed, and a Thumb tail bit.

### 8.2 Hashes

| Item | SHA-256 |
|---|---|
| Image (584 B) | `a6808ef2f73e39a4127351668f4e0d44df22e51f3a4f569ba6b4a44f83c0ff4f` |
| Script | `fc79ff0d9a18e976d57fd06e84536e0d3faa0e453bb6f3b39c20673bd9b97135` |
| Tool | `00690becf6357e8867c535ee2933ffff59915d49a31b40d24f646405c70907da` |

### 8.3 Tool mode and unchanged plans

`tools/h12/sidc-payload.py --memread` adds a fourth selectable round; the existing outputs are byte-identical:

| CLI | SHA-256 |
|---|---|
| `--plan` | `649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300` |
| `--plan --merged` | `b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a` |
| `--plan --readout` | `48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074` |
| `--check-image` | `a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157` |
| `--check-image --readout` | `31e3b0cecf7c36c97a6538b064761ba4585bb0a4933103f1c8c1f0f4e4b9cf45` |
| `--plan --memread` (stage 1 default) | `8647145b8035cc20e0fa0b093df8bd03d8190a76102d3530d24d785d6b1594d4` |
| `--check-image --memread` | `e8f09a05e8645bb57b9816666576bc76a6f6f091ea3e3ba0090e697a23a20c62` |

The T-240/T-241/T-242/T-246/T-247 suites still pass (17/17, 22/22, 16/16, 32/32, 104/104). The new stub round (in the T-249 script) drives the real `_round_body_memread` against a fake camera: mode 0 PASS (15 words, checksum), mode 2 PASS (2 words), n = 0 INCONCLUSIVE (rc 122), a corrupted request ANOMALY (rc 123), and the family restored before both reseats.

**A6 = PASS.**

---

## 9. Stage 1 — the CP15 + CPSR snapshot (ready for an owner proposal)

**One live round, one owner approval.** Request mode 0, args 0, check `0x5A5A5A5A`; counter seed `0x5A5A0000`.

* P0 baseline: hook family, heads, code and output stability double-reads, COLDDATA tail, **sentinel block `0xDE6`**.
* P1: write the 40 code blocks + 64 output blocks; verify by read-back.
* P2: merged pop under `0x40002740` (heads must move; counter must stay `0x5A5A0000`, `RES_STATE` 0; output unchanged; code unchanged); restore the family, verify, reseat, re-read the output (unchanged).
* P3: install the payload at `0x40E4E900`; owner card-out; the payload runs once per freed node; read `0xE16` (SAVE_R0/R1/COUNTER/RES_STATE), `0xE26` (COUNT/SUM/MAGIC/ARG0), `0xE36` (ARG1/FLAGS/DATA0/DATA1) and the 64-block sweep; restore, verify, reseat.
* P4: final state/hook/heads/tail/sentinel.

**Expected values to compare:** `CPSR & 0x1F = 0x1F`; `TTBR0 = 0x3F00404A` (or the runtime variant), `TTBCR = 0x21`, `DACR = 1`, `SCTLR = 0x20C5187D`, `PRRR/NMRR` recorded (unprogrammed by this image), `MIDR` a Cortex-A7 part number, `MPIDR` 0 or the core ID. None of these is assumed — the read is the evidence.

**Pre-declared outcomes:** **PASS** = counter = seed+n (n ≥ 1), `RES_STATE=1`, `RES_MAGIC`, `RES_COUNT=15`, `RES_SUM` = the checksum of the 15 captured words, echoes 0, CPSR mode 0x1F. **INCONCLUSIVE** = counter moved but the result block is empty (the payload ran; the CP15 path did not). **FAIL** = hang/crash (power-cycle; the state is volatile). **ANOMALY** = counter/state inconsistent, the output/sentinel changed at the merged pop, or the result moved after the reseat.

**Why this is the right first live step:** it answers A1 at runtime, delivers MIDR (the F62 label corrections become unconditional), and captures the MMU configuration that gates every later read. It reads no memory outside the window.

---

## 10. Stage 2 — the runtime L1 table (conditional on Stage 1)

Only if Stage 1 shows `TTBR0` base `0x3F004000` and `TTBCR.N = 1`. One round per entry run (each round = one merged pop + one payload pop):

| Round | Request (mode 1) | Reads | Purpose |
|---|---|---|---|
| S2a | `arg0 = 0x3F004000`, `arg1 = 16` | L1[0x000..0x00F] | low VA: is section 0 a page table (the builder) or a section? |
| S2b | `arg0 = 0x3F005038`, `arg1 = 1` | L1[0x40E] | **T218-9**: the runtime 0x40E entry |
| S2c | `arg0 = 0x3F004FC0`, `arg1 = 1` | L1[0x3F0] | the table's own section: identity section vs page table |
| S2d | `arg0 = 0x3F005000`, `arg1 = 32` | L1[0x400..0x41F] | the APP image, the window, the heap (`0x418xxxxx`) |

Decode each descriptor with §7.2. **If L1[0] is a page table, stop** — the L2 read (PA `0x3F006000`/`0x3F006400`, or whatever the runtime entry points to) is a separate stage, because the table's own L2 must be shown mapped first. If L1[0] is a section, the low 1 MiB is directly readable and Stage 3 may target it.

**Pre-declared outcomes:** **PASS** = every requested entry captured, checksums match, the set is internally consistent (e.g., L1[0x40E] is a section whose base is 0x40E or a page table whose L2 is named); **INCONCLUSIVE** = the payload did not run; **STOP** = L1[0x3F0] is not a mapping of the table base (do not propose Stage 3); **ANOMALY** = inconsistent result/echo; **FAIL** = hang.

---

## 11. Stage 3 — bounded reads of proven-safe addresses (conditional on Stage 2)

Only addresses that Stage 2's decode proves are mapped, domain 0, PL1-readable, Normal and not MMIO. The payload copies words only; the host owns the decision and the request block.

* **First target:** VA `0xB34` (the F64 service). Under the partial builder this is PA `0x3F000B34`; if L1[0] is a page table, the L2 large-page descriptor must be read and decoded first. Start with 0x20 B (the entry and its first instructions), then 0x100 B, then the 0x674-byte blob (`0x3F000000..0x3F000674`) in 0x380-byte chunks (one round each).
* **Then** whatever the L1 map shows for H13: any low-address pre-main code reachable through the same alias, and the `0x3F0` window contents.
* Each chunk returns DATA plus `RES_SUM`; the host recomputes the sum over the captured words (self-verification of the read-back path) and checks the echoes. The bytes are **evidence**, not execution; storing firmware code follows the extraction rule (`firmware/extracted/`, owner approval, SHA-256, exact provenance). CP15 values and L1 descriptors may be committed as this report's data.

**Pre-declared outcomes:** **PASS** = every requested byte range captured, echo/checksum agree, the capture is stable across the post-reseat read; **INCONCLUSIVE** = no free/payload did not run; **ANOMALY** = checksum/echo mismatch or a post-reseat change; **FAIL** = hang (power-cycle; the state is volatile).

---

## 12. What only a live round can establish

1. That the merged recipe publishes a **584-byte** payload and the 64-block output (F84 proved it for 32 B).
2. The runtime mode (A1) and the CP15/MMU values (Stage 1).
3. The runtime L1 entries and, through them, T218-9 (Stage 2).
4. Whether the `0xB34` service is reachable and what it contains (Stage 3).
5. Whether the mount after the reseat leaves the output and the sentinel block untouched (the census predicts it; the live re-read tests it).

---

## 13. Reproduction

```sh
python3 -I scripts/disassembly/t249_memory_read.py            # 96 checks, full report
python3 -I scripts/disassembly/t249_memory_read.py --check    # failures + summary
python3 -I scripts/disassembly/t249_memory_read.py --no-clang # if clang is unavailable
python3 -I scripts/disassembly/t249_memory_read.py --print-words
python3 -I tools/h12/sidc-payload.py --check-image --memread
python3 -I tools/h12/sidc-payload.py --plan --memread
python3 -I tools/h12/sidc-payload.py --plan --memread --stage 2 --l1-start 0x40E --l1-count 1
python3 -I tools/h12/sidc-payload.py --plan --memread --stage 3 --src 0xB34 --len 0x20
```

The script fails closed on the slice SHA-256/size and the index SHA-256; it runs the T-216 `WindowMap` itself, so the census numbers above are recomputed on every run. Two runs are byte-identical.

---

## 14. Single best next experiment

**Propose the Stage 1 round (mode 0) as the next owner-approved live stage.** One merged pop and one payload pop deliver the runtime CPSR/MIDR/MPIDR and the full MMU configuration (TTBR0/TTBCR/DACR/SCTLR/ACTLR/PRRR/NMRR), settle A1 on the device, and gate Stage 2. The round reads no memory outside the F79 window, writes nothing below offset `0x400`, restores and verifies the hook family before every reseat, and its PASS/INCONCLUSIVE/FAIL/ANOMALY outcomes are pre-declared. Do not combine it with Stage 2 or with any host file operation; the request block, the 64-block capture and the sentinel read are the whole round.
