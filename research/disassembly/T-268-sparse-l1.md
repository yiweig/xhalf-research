# T-268 — the sparse L1 dump (Phase A static design)

**Task:** T-268 (Linear `XHF-459`). **Status:** static, read-only, offline; **no live round is authorised by this task** — the lead validates this design and then brings the owner the round as its own approval request. Nothing here is a promotion; the lead owns canonical grades.

**Script:** `python3 -I scripts/disassembly/t268_sparse_l1.py` → **136/136 checks PASS**, exit 0 (exit 1 = a self-check failed; exit 2 = slice/index/dependency). Two consecutive runs are byte-identical. The tool amendment is **staged, not applied** (this session's edit policy denies `tools/` and `tests/`): `--emit-patch` prints the exact unified diff (verified to apply with `patch -p1` and to produce a byte-identical tool to `--emit-patched-tool`), and `--emit-stub` prints the stub test for the lead to place at `tests/t268-sparse-l1-stub.py`. The stub test was executed here against the patched copy and is 8/8 PASS (see §7.6).

**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified every run); index SHA-256 `323f6ed0…22a5` (verified; no index query is used — every claim below is raw-byte level). `VA = 0x40000000 + file offset` (**PROVISIONAL**, inherited).

**Image (this task):** **104 words / 416 B**, entry **`0x40E4EF10`** (window offset `0x100E`, layout B), SHA-256 **`b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41`**, hand encoder == clang byte for byte. New plan hashes: `9319d56e…29c0f` (`--plan --memread-l1s --resume 0`) and `a9544ae3…52b8fa` (`--resume 1024`); new check-image hash `ab7eeb11…08eed8`.

**Inputs:** the T-268 brief; T-258 (`research/disassembly/T-258-l1-read-payload.md` — the mode-1 L1 read, the MMU gate, the descriptor mask) and T-261 (`research/disassembly/T-261-bounded-read-payload.md` — the mode-2 bounded read, the `L2[0]` pre-check, the abort clause); T-249 (`scripts/disassembly/t249_memory_read.py` — the encoder, the interpreter, the request/result header); T-252/T-255/T-256/T-257 (the layout-B placement arc and F87); T-260/F88 and the §33 capture `research/captures/l1read-stage2-capture-2026-12-01.txt`; `tools/h12/sidc-payload.py` at HEAD `b575353` (SHA-256 `63a32293…dc972`, 130,341 B, carrying the T-258 and T-261 amendments).

**Bounds kept:** no device/USB/camera operation; no extraction; **no edit to `tools/h12/sidc-payload.py` or `tests/`** (the amendment is staged — see §7); no write to `firmware/original/`; no Linear/Notion write; no legacy repository access; no live driver path invoked (only `--plan` / `--check-image` runs of temp copies).

---

## 0. Answer in one paragraph

Yes — with a design that fits the live-proven layout and closes the table in one or a few rounds. **One 416-B image at `0x40E4EF10`** (the same entry, span and output region as T-258/T-261, 16 B of span margin) scans **all 2048 first-level descriptors** of the measured TTBR0 table (`VA 0x3F004000..0x3F006000`, `TTBCR.N=1`) **twice**: pass 1 accumulates the **whole-table 32-bit checksum and the total non-zero count** (independent of the resume index, so every round is self-describing), and pass 2 re-scans from a host-supplied resume index and emits **(u32 index, u32 descriptor)** pairs for every non-fault entry into the unchanged 352-B data area — **44 pairs per round**, with **`RES_NEXT` = 2048** when the scan reached the end and **`RES_NEXT` = the first non-zero index that did not fit** on overflow. Before **any** table read it re-reads TTBR0/TTBCR (`mrc`) and requires the twice-measured gate, then reads **`L2[0]` at VA `0x3F006400`** and requires T-261's 64-KB-large-page word — the descriptor that governs the **entire** 8-KB table (the table is wholly inside the 64-KB page), so after that one read every address the scan touches is governed by a descriptor the payload has just seen. The whole design fits the instruction budget (**≤ 32,836 instructions**, 24,778 measured on the §33 table), writes only its own RAM window, uses no stack and only `r0–r3`/`r12`, and calls the installed hook with `r0`/`r1` intact. The **capacity answer** is **44 pairs per round**; with the §33 table (33 non-zero entries) **one round completes the dump and the capture is self-verifying end-to-end** (`RES_COUNT == pairs` and `RES_SUM == Σ descriptors`). The tool amendment is **11 anchored hunks**, all **13 pre-existing plan/check-image outputs are byte-identical to their pins**, the new mode is exercised by a stub round that executes the real image, and the outcome text is fixed in advance (§8).

---

## 1. Grades

| Req | Check | Grade | One line |
|---|---|---|---|
| **D1** | guard / counter / tail / AAPCS | **PASS** | T-249 skeleton kept (words 1–5, 7 identical to the live-proven image); counter increments on every invocation and the request runs only when `counter+1 == SEED+1`; `ldr pc` tail with `r0`/`r1` restored from `OUT+0x18/0x1C`; Capstone: **no stack or multiple-register instruction**, no write to `r4–r11`/`lr`/`sp`. |
| **D2** | pre-checks before any table read | **PASS** | `TTBR0 & 0xFFFFE000 == 0x3F004000` (masked: base only) and `TTBCR == 0x21` **whole word** (N=1, PD0=0, PD1=1), then **`L2[0]` at `0x3F006400` read and checked** with T-261's `(w & 0xFFFF0033) == 0x3F000011`; the descriptor is recorded at `OUT+0x3C` **before** the compare; refusals `0xE0/0xE1/0xE2/0xE3` each with **exactly 0 reads** (and 1 read at `0xE3`). Masking decision justified in §3.3 — the existing T-258/T-261 gate is **live-proven in three rounds**. |
| **D3** | scan / emit / count / checksum / resume | **PASS** | indices 0..2047 from the host resume index; `(u32 index, u32 descriptor)` per non-fault entry; `RES_COUNT` = total non-zero count over all 2048 (resume-independent); `RES_SUM` = 32-bit sum over all 2048 words; `RES_NEXT` = next resume index (`0x800` = complete) and therefore the overflow signal; every read inside `[0x3F004000, 0x3F006000)`; 30+ interpreter scenarios PASS, including overflow, resume-after-overflow and a 6-round reassembly. |
| **D4** | fit / capacity | **PASS** | 104 words / 416 B at `0x40E4EF10`, end `0x40E4F0B0` (off `0x11AE`), span 432 B → **16 B margin**, **0x38 B** to object 1's `+0x400` block, output unchanged; **44 pairs per round**; placement invariants P1–P9 re-derived from the slice with the layout-A and T-249-output negative controls. |
| **D5** | duration | **PASS** | deterministic bound **≤ 32,836 instructions** (pass 1 = 2048×6, pass 2 ≤ 2048×10); **24,778 measured** on the §33 table; no lock, no blocking, no IRQ mask, reads are cacheable Normal WB; the argument that it is harmless is in §6. |
| **D6** | tool mode / dual encoder / unchanged pins | **PASS** (staged) | `--memread-l1s --resume N` with a mode-3 request, plan header, ranged CLI validation, a mode-3 sweep that **dispatches before** the existing sweep body, host-side descriptor decode (`--decode`), dual encoder byte-identical, image/plan/check-image hashes recorded, stub round rc 0; **all 13 pre-existing CLI outputs byte-identical** (8 plans incl. both live `--memread-c` plans, 5 check-image paths) and the mode-0/1 sweep results identical old-vs-new. **Applied: no** (policy) — diff emitted, verified with `patch -p1`, stub test supplied and executed. |
| **D7** | pre-declared outcomes | **PASS** | PASS / INCONCLUSIVE / FAIL / ANOMALY / **REFUSED** plus the abort clause and the acceptance gate, in §8. |

---

## 2. D1 — the image

### 2.1 Layout and the exact end

| Item | Value |
|---|---|
| Entry `A` | `0x40E4EF10` (layout B, object 1 + `0x228`; window offset `0x100E`, `0x100E mod 4 = 2`) |
| Image | **104 words = 416 B = `0x1A0`**, `[0x40E4EF10, 0x40E4F0B0)` |
| End | VA `0x40E4F0B0`, window offset **`0x11AE`** |
| Span | `[0x40E4EF10, 0x40E4F0C0)` = **432 B = 27 × 16-B blocks**, end offset `0x11BE` |
| Span margin | **16 B** (one block; the tool zero-pads 4 words) |
| Upper boundary | object 1's `+0x400` block at `0x40E4F0E8` → **0x38 B** clear of the image end |
| Lower boundary | object 1's short-name field ends `0x40E4EEF8` → the span starts **0x18 B** above it |
| Output | unchanged: `[0x40E4EB00, 0x40E4ECA0)` (26 blocks, data at `+0x40`, 352 B) |
| Pool | 9 words at `0x40E4F08C`; the tail's inline word is at word 94 |

Word index → VA (`0x40E4EF10 + 4·i`): `entry` 0 → `0x40E4EF10`; magic 9 → `0x40E4EF34`; mode 13 → `0x40E4EF44`; checksum 16 → `0x40E4EF50`; resume bound 27 → `0x40E4EF7C`; `RES_RESUME` store 29 → `0x40E4EF84`; MMU gate 30 → `0x40E4EF88`; `L2[0]` pre-check 39 → `0x40E4EFAC`; pass-1 setup 47 → `0x40E4EFCC`; `p1` 51 → `0x40E4EFDC`; sum/count stores 57 → `0x40E4EFF4`; pass-2 setup 60 → `0x40E4F000`; `p2` 65 → `0x40E4F014`; `cont` 72 → `0x40E4F030`; `fin` 75 → `0x40E4F03C`; `bad` 82 → `0x40E4F058`; `badargs` 84 → `0x40E4F060`; `badtab` 86 → `0x40E4F068`; `badmap` 88 → `0x40E4F070`; `store` 89 → `0x40E4F074`; `tail` 90 → `0x40E4F078`; pool 95 → `0x40E4F08C`.

### 2.2 The image words (little-endian, word 0 = `0x40E4EF10`)

```
0xE59FC174 0xE58C0018 0xE58C101C 0xE59C3020 0xE2833001 0xE58C3020
0xE59F2160 0xE1530002 0x1A000050 0xE59C3000 0xE59F2154 0xE1530002
0x1A000044 0xE59C0004 0xE3500003 0x1A000041 0xE59C1008 0xE59C200C
0xE59C3010 0xE0833001 0xE0833002 0xE0833000 0xE59F0128 0xE0833000
0xE59C0014 0xE1530000 0x1A000036 0xE3510B02 0x2A000036 0xE58C1034
0xEE123F10 0xE59F0108 0xE0033000 0xE59F0104 0xE1530000 0x1A000031
0xEE123F50 0xE3530021 0x1A00002E 0xE2803B09 0xE5930000 0xE58C003C
0xE59F30E4 0xE0003003 0xE59F00E0 0xE1530000 0x1A000028 0xE59F10CC
0xE281CA02 0xE3A02000 0xE3A00000 0xE4913004 0xE0822003 0xE3530000
0x12800001 0xE151000C 0x1AFFFFF9 0xE59FC090 0xE58C202C 0xE58C0028
0xE59C2008 0xE2411A02 0xE0811102 0xE28C0040 0xE280CF56 0xE4913004
0xE3530000 0x0A000003 0xE150000C 0x8A000004 0xE4802004 0xE4803004
0xE2822001 0xE3520B02 0x1AFFFFF5 0xE59FC048 0xE58C2038 0xE59F3060
0xE58C3030 0xE3A03001 0xE58C3024 0xEA000007 0xE3A020E0 0xEA000004
0xE3A020E1 0xEA000002 0xE3A020E2 0xEA000000 0xE3A020E3 0xE58C2024
0xE59C0018 0xE59C101C 0xE59FF000 0xE320F000 0x4005B90C 0x40E4EB00
0x5A5A0001 0x52455100 0x5A5A5A5A 0xFFFFE000 0x3F004000 0xFFFF0033
0x3F000011 0x52454144
```

Words 95–103 are the pool `OUT(0x40E4EB00), SEED+1, "REQ\0", SALT, MASK(0xFFFFE000), TTB(0x3F004000), DMASK(0xFFFF0033), DEXP(0x3F000011), "READ"`; word 94 is the tail literal `0x4005B90C`. 95 instruction words + 9 pool words = 104.

### 2.3 The skeleton that was kept, and the two new cores

The first nine words are the T-249 entry, unchanged in shape: `ldr r12,=OUT`; `str r0,[r12,#0x18]`; `str r1,[r12,#0x1C]`; `ldr r3,[r12,#0x20]`; `add r3,#1`; `str r3,[r12,#0x20]`; `ldr r2,=0x5A5A0001`; `cmp r3,r2`; `bne tail`. The request header (`0x00` magic, `0x04` mode, `0x08/0x0C/0x10` args, `0x14` checksum, `0x18/0x1C` saves, `0x20` counter, `0x24` state, `0x28/0x2C/0x30/0x34/0x38/0x3C` results) and the tail (`ldr r0,[r12,#0x18]`; `ldr r1,[r12,#0x1C]`; `ldr pc,[pc,#0]`; `nop`; `.word 0x4005B90C`) keep the T-249 offsets.

**New core 1 — pass 1 (whole-table count and checksum):**

```
        ldr   r1,=0x3F004000      ; the table
        add   r12,r1,#0x2000      ; the table end (8 KB)
        mov   r2,#0                 ; checksum
        mov   r0,#0                 ; non-zero count
p1:     ldr   r3,[r1],#4
        add   r2,r2,r3              ; sum over every word (a fault adds 0)
        cmp   r3,#0
        addne r0,r0,#1              ; count += (w != 0)
        cmp   r1,r12
        bne   p1
```

**New core 2 — pass 2 (emit pairs from the resume index):**

```
        ldr   r2,[r12,#0x08]        ; the resume index (host arg0)
        sub   r1,r1,#0x2000         ; r1 = TABLE (pass 1 left TABLE_END)
        add   r1,r1,r2,lsl #2       ; src = TABLE + 4*resume
        add   r0,r12,#0x40          ; dst = OUT+0x40
        add   r12,r0,#0x158         ; the last legal pair slot (OUT+0x198)
p2:     ldr   r3,[r1],#4
        cmp   r3,#0
        beq   cont                  ; a fault descriptor is never emitted
        cmp   r0,r12
        bhi   fin                   ; full: r2 is RES_NEXT
        str   r2,[r0],#4            ; the index
        str   r3,[r0],#4            ; the descriptor
cont:   add   r2,r2,#1
        cmp   r2,#0x800
        bne   p2
fin:    ldr   r12,=OUT              ; r2 == 0x800 on the complete path
        str   r2,[r12,#0x38]        ; RES_NEXT
        ...
```

`r12` is used three times for different things and the image says so explicitly: `OUT`, then the pass-1 end (`TABLE_END`), then the pass-2 destination limit (`OUT+0x198`), then `OUT` again at `fin`. Only `r0–r3` and `r12` are written; there is **no stack or multiple-register instruction** and **no write to `r4–r11`/`sp`/`lr`** (Capstone over the instruction stream, R1.5/R1.6).

### 2.4 Two independent encoders, and three mutations

The hand encoder (T-249's `assemble` with `enc_dp_reg`/`enc_dp_imm`; `and` and the conditional `addne` are emitted through `word`) and clang (`-target armv7-none-eabi`) produce **byte-identical** 416 B (R1.14). Clang resolves every literal by label, so it computes the PC-relative displacements itself; the hand path is independently verified by recomputing each site's target from the encoded stream (R1.10/R1.15) and every branch target from Capstone (R1.11/R1.13).

Three mutations are **simulated with the real interpreter**, not merely word-pinned:

* replace `bne tail` (word 8) with a `nop` and invoke with `counter = seed+5`: the mutated image **acts** (`RES_STATE=1`) while the real image does nothing (M1/M1a) — the guard is load-bearing;
* narrow `cmp r0,#3` to `cmp r0,#2` (word 14) and pass a mode-2 request: the mutated image **accepts** it while the real image refuses with `0xE0` (M2/M2a);
* widen the resume bound `cmp r1,#0x800` to `cmp r1,#0x1000` (word 27) and pass `resume = 2500`: the mutated image reads **outside the table** (`0x3F006…`) and the model raises (M3) — the bound is load-bearing.

### 2.5 The placement invariants (positive control) and the negative controls

Reproduced from the slice bytes (P1–P9): the writer store `0xE5C23200` (`strb r3,[r2,#0x200]`) at `0x40034DE4`; the object bases `VFS 0x40E4E8A0`, `OBJ0 0x40E4E8B8`, `OBJ1 0x40E4ECE8` from the `FUN_4005c3b4` literals; the `0x430` stride; the observed live write at `OBJ0+0x200`; the span `0x18 B` above `OBJ1+0x210` and `0x28 B` below `OBJ1+0x400`; the output region between the writer field and the sentinel. Negative controls: the layout-A span `0x40E4E900..0x40E4EAB0` **does** intersect object 0's long-name buffer (the F71 exposure), and the T-249 output `[0x40E4ED00,0x40E4F100)` **does** intersect object 1's name field and `+0x400` block.

---

## 3. D2 — the pre-checks, and the masking decision

### 3.1 The chain, from the slice bytes (all words absolute source bytes; VA `= 0x40000000 + offset`)

* `0x40001124 str r2,[r3,#0xfc0]` (`0xE5832FC0`), with the literals `0x40001148 = 0x3F006401` and `0x40001134 = 0x3F004000` → **`L1[0x3F0] = 0x3F006401`**.
* `L1[0x3F0]` decodes as a **page table at `0x3F006400`, domain 0** (R2.2). Index `(0x3F004000 >> 20) & 0x7FF = 0x3F0`, so this is the entry that governs the table's own VA (R2.8).
* The 16-entry fill immediate is `0x4000113C = 0x3F005415` (R2.3) → at L2, a **64-KB large page, base `0x3F000000` (identity), AP[1:0]=01 → PL1 RW, XN=0, Normal WB-WA, shareable via TEX[0]** (R2.4).
* The whole 8-KB table `[0x3F004000, 0x3F006000)` is inside that one 64-KB page, and so is the pre-check's own VA `0x3F006400`; both use **L2 index 0** (R2.5/R2.6).
* The alternative Boot-ROM shape, the identity **section** `0x3F015406`, gives the same rights and would be accepted by the descriptor check's mask (it differs only in type/base form).

### 3.2 What the payload checks, exactly (in order, before each action)

| # | Check | Words | Refusal | What it rules out |
|---|---|---|---|---|
| 1 | first invocation: `counter+1 == SEED+1` | 9 | — (tail) | a second run doing the request again |
| 2 | `REQ_MAGIC == "REQ\0"` | 4 | `0xE0` | an unprepared output region |
| 3 | `mode == 3` exactly | 3 | `0xE0` | a mode-0/1/2 request against the wrong image |
| 4 | `mode + arg0 + arg1 + arg2 + SALT == REQ_CHECK` | 11 | `0xE0` | a torn/partial request; binds both reserved args |
| 5 | `resume < 2048` (unsigned) | 2 | `0xE1` | a resume index that is not a first-level index (the scan would leave the table) |
| 6 | `RES_RESUME` recorded at `OUT+0x34` | 1 | — | provenance of the resume index in the capture |
| 7 | `TTBR0 & 0xFFFFE000 == 0x3F004000` | 6 | `0xE2` | reading a different first-level table |
| 8 | `TTBCR == 0x00000021` | 3 | `0xE2` | TTBR0 walks disabled, TTBR1 active, or a different VA split |
| 9 | **read `L2[0]` at VA `0x3F006400`**, record it at `OUT+0x3C`, require `(w & 0xFFFF0033) == 0x3F000011` | 8 | `0xE3` | a fault, a different 64-KB base, a non-large-page type, AP[1:0]≠01 |
| 10 | pass 1: checksum + count over all 2048 | 12 | — | — |
| 11 | pass 2: emit pairs from `resume`, stop at 44 | 15 | — | — |
| 12 | publish `RES_SUM`, `RES_COUNT`, `RES_NEXT`, `RES_MAGIC`, `RES_STATE=1` | 7 | — | — |

Total 95 instruction words + 9 pool words. The descriptor is stored **before** it is compared, so a `0xE3` refusal always carries the word that caused it in `RES_DESC`. The `L2[0]` pre-check is **T-261's check, byte for byte** (`add r3,r0,#0x2400`; `ldr r0,[r3]`; `str r0,[r12,#0x3C]`; `ldr r3,=DMASK`; `and`; `ldr r0,=DEXP`; `cmp`; `bne badmap`), including the AP==01-exact mask (the F73/T-262 amendment in force at §34).

### 3.3 The masking decision (the lead's clarification)

**Decision: keep T-258's `TTBR0 & 0xFFFFE000 == 0x3F004000` and T-261's whole-word `TTBCR == 0x21`. Do not widen either.**

* **Why mask TTBR0 at all.** With `TTBCR.N = 1` the TTBR0 table base is `TTBR0[31:13]` and the low 13 bits are **table-walk attributes** — bit 6 (IRGN[0]), bit 3 (RGN[0]) and bit 1 (S) are set in the measured `0x3F00404A`. None of them changes *which* table is walked or what the entries mean, so requiring them to be byte-identical would refuse a legitimate boot for no evidential gain. The mask compares exactly the base (R2.15/R2.16). A variation in those bits is accepted (R2.17, and R4.22 in the interpreter).
* **Why not mask TTBCR.** Every one of its live fields is load-bearing for this design: `N=1` fixes the table at **2048 entries / 8 KB** (the whole scan geometry), `PD0=0` keeps TTBR0 walks enabled (with `PD0=1` the scan's very first `ldr` faults), and `PD1=1` is why the scan over TTBR0 is the **complete** map (no VA ≥ `0x80000000` can be mapped). A mask would accept `0x31` (`PD0=1`) and `0x20` (`N=0`, a 16-KB table / 4-GB split) — R2.19. Requiring the exact word cannot refuse a legitimate boot: `0x21` was measured in F86 and F87 and reproduced in F88, **and the identical whole-word check has already passed in three live payload rounds** (§33/§34/§35 all returned `RES_STATE=1`) — R2.20.
* **Precedent.** Both checks are T-258's/T-261's, unchanged in form; the descriptor check reuses T-261's `RES_DESC` mask-and-compare (AP==01 exactly, all other bits masked), which T-262 validated and the §34/§35 rounds exercised.

### 3.4 The measured anchors (re-read from the committed capture by the script)

* `research/captures/l1read-stage2-capture-2026-12-01.txt`: `RES_COUNT = 50`, `RES_SUM = 0x9F0C38C7` — recomputed over the 50 captured words and equal (R2.9).
* `L1[0x000..0x00F]` **all zero** (R2.10); `L1[0x3F0] = 0x3F006401` (R2.11); the 32 APP entries are uniform identity sections `0x4XX15406` (R2.12); `L1[0x40E] = 0x40E15406` (R2.13); the duplicated read agrees (R2.14). These 33 words are the model's table for R4 and the informational cross-check in the live sweep.
* The four measured quarters of the 64-KB page and the successful reads in the §33/§34/§35 rounds are why the `L2[0]` word was read live three times (`RES_DESC = 0x3F005415` three times) — this design reuses that exact check.

### 3.5 Why the scan cannot fault after the pre-check

After `L2[0]` returns a word that passes the mask, **every** address in `[0x3F000000, 0x3F010000)` is governed by a descriptor the payload has just seen: type `01`, base `0x3F000000`, AP[1:0]=`01`, so the scan is an identity-mapped, PL1-readable, Normal read and cannot fault. The table `[0x3F004000, 0x3F006000)` is entirely inside that page (R2.5). The **only** read that can still abort is the pre-check itself, if the runtime `L2` is not the builder's fill — the T-258 §3.5 class, now narrowed from "the target's quarter is unverified" to "the one descriptor that governs the entire scan is read first". The abort clause is in §8.2.

---

## 4. D3 — the scan, the pair format, and the resume program

### 4.1 Read geometry

| Item | Value | Evidence |
|---|---|---|
| Table | `VA 0x3F004000..0x3F006000` = **2048 × 4 B = 8 KB** | `TTBCR.N=1` → `2^(12−N) = 2048` entries; base `TTBR0[31:13] = 0x3F004000` (8-KB aligned) |
| Index → VA | entry `i` describes the 1-MB region `[i<<20, (i+1)<<20)`; 2048 × 1 MB = **2 GB** = the whole TTBR0 range | `PD1=1` → nothing above `0x80000000` is mapped, so the scan is the complete live map |
| Reads | 2048 (pass 1) + at most `2048 − resume` (pass 2, which stops at overflow) words, all inside the table, plus **one** `L2[0]` read at `0x3F006400` | R4.8/R4.9: 4096 table reads + 1 L2 read on a resume-0 complete round |
| Writes | only `[0x40E4EB00, 0x40E4ECA0)` (header + pairs) | R4.10; 76 writes on the §33 round |
| Loop bound | both passes are bounded by a register comparison against a constant end/limit — no unbounded loop | 2048 iterations each, end-exclusive |

### 4.2 The pair format and the emitted record

| `OUT+` | Field | Meaning |
|---|---|---|
| `0x28` | `RES_COUNT` | **the total number of non-zero L1 entries** over all 2048 (resume-independent) |
| `0x2C` | `RES_SUM` | **32-bit checksum over all 2048 descriptors** (zeros add nothing, so it equals the sum over the non-zero ones) |
| `0x30` | `RES_MAGIC` | `"READ"` |
| `0x34` | `RES_RESUME` | the resume index this round started from (echo, written before any read) |
| `0x38` | `RES_NEXT` | **the next resume index**: `0x800` = the scan reached the end; otherwise the first non-zero index that did not fit (the overflow signal) |
| `0x3C` | `RES_DESC` | the `L2[0]` word the payload read and checked |
| `0x40+8k` | `index` | the first-level index (u32; `0 ≤ index < 2048`) |
| `0x44+8k` | `descriptor` | the raw first-level descriptor word (u32, never zero) |

**Capacity: 44 pairs per round** (`0x1A0 − 0x40 = 0x160 = 352 B ÷ 8`). The data area is zeroed by the host pre-state and the payload writes only non-zero descriptors, so **the first zero descriptor terminates the pair run** — no length field is needed and `RES_COUNT`/`RES_NEXT` disambiguate a full 44-pair round.

**Why the pair is 8 B and not 6.** `(u16 index, u32 descriptor)` would be 6 B and unaligned; every store in the image is a word `str rX,[r0],#4`. 8 B/pair costs 25 % capacity and buys word-aligned stores only, which is the same store class the live-proven images use. With the §33 table (33 non-zero) the cost is invisible: one round completes the dump and still leaves 11 pair slots.

**Self-verification semantics.** Because pass 1 is resume-independent, `RES_COUNT` and `RES_SUM` are a fingerprint of the **whole** table in **every** round: they must be identical in all rounds of one dump (a change means the table moved between rounds — R4.32), and when a round completes from `resume = 0` the capture covers every non-zero entry, so `RES_COUNT == pairs` **and** `RES_SUM == Σ descriptors` — an end-to-end check the host can perform without trusting anything but the capture (R4.2/R4.3, and the mode-3 sweep enforces both).

### 4.3 The resume program

| Situation | `RES_NEXT` | Next round |
|---|---|---|
| ≤ 44 non-zero entries, `resume = 0` | `0x800` | **done**; the capture is the whole table |
| > 44 non-zero entries | the first index that did not fit | `--resume RES_NEXT`; repeat until `RES_NEXT == 0x800` |
| resumed round with nothing left | `0x800` | done (0 pairs) |

Progress is guaranteed: with 44 slots, a resumed round either emits at least one pair (so `RES_NEXT` strictly increases) or reports `0x800`. The interpreter checks the whole program on a 233-entry table: **6 rounds, 233 entries, one checksum** (R4.31).

---

## 5. D4 — fit and capacity

| Item | Value |
|---|---|
| Code | 416 B in the 432-B span → **16 B margin**, `0x38 B` to `+0x400`, `0x18 B` above the short-name field |
| Output | unchanged `[0x40E4EB00, 0x40E4ECA0)` (the writer field ends `0x40E4EAC8`, the sentinel is `0x40E4ECE8` → the output ends `0x48 B` below it) |
| **Pairs per round** | **44** |
| Rounds to dump | `ceil(non_zero / 44)`, and 1 if `non_zero ≤ 44` (33 on the §33 table) |

Nothing new is installed and nothing outside the two proven regions is touched: the tool's code span (27 blocks at `0x100E`) and the output region (26 blocks at `0x0BFE`) are the same constants T-257/T-258/T-261 used.

---

## 6. D5 — duration and harmlessness

**Bound.** From the encoded program, not guessed: request/checks + gate + pre-check ≤ 46 instructions; pass-1 setup 4; pass 1 = `2048 × 6 = 12,288`; result stores + pass-2 setup 8; pass 2 ≤ `2048 × 10 = 20,480` (the loose per-iteration bound; a table with ≥ 45 non-zero entries exits at the 45th); epilogue 7; tail 3. **Total ≤ 32,836 instructions.** Measured in the interpreter on the §33 table: **24,778** (33 pairs, both passes complete); 18,941 on the 233-entry table (overflow at the 45th).

**Harmlessness.**

1. **No lock, no blocking, no allocation.** The payload only reads one page twice and writes 8 B/2 words into its own RAM window. It never calls into the FS, never touches the SD or internal storage, and never writes outside `[0x40E4EB00, 0x40E4ECA0)`.
2. **Interrupts stay enabled.** The hook runs with `CPSR = 0x6000001F` (F86/F87: System mode, I=F=0), and the payload issues **no** CPSR write and no `cpsid`; an IRQ can be taken in the middle of the scan and the scan resumes — exactly as the four prior payload rounds behaved.
3. **Bounded and cacheable.** 4096 word loads over 128 cache lines of a Normal WB page (plus the one `L2[0]` load); the loops are register-bounded. At the core's clock — not established by this task — the whole scan is tens to a few hundred microseconds; even at an implausibly low 10 MHz the bound is 3.3 ms, far below any filesystem timeout, and the callback is the FreeNode path where T-257/T-260/T-263/T-264 already ran payloads with the VFS lock held.
4. **No persistent state.** The only memory effect is the owner's existing output window plus the payload's own header; a fresh boot re-initialises both.

---

## 7. D6 — the tool mode (staged), the pins, and the stub

### 7.1 What the amendment is

`tools/h12/sidc-payload.py` is **untouched by this task** (the script only reads it, and this session's edit policy denies `tools/`). The amendment is **11 anchored hunks**; each anchor occurs exactly once in the HEAD source, and the script verifies that (R5.1), applies them to an in-memory copy **and** to temp copies that are run as **real CLIs** (R5.4–R5.9). `--emit-patch` prints the exact unified diff; **verified**: `patch -p1` applies it and the result is byte-identical to `--emit-patched-tool` (see §10).

**New opt-in mode:** `--memread-l1s --resume N` (implies `--memread-b`, which implies `--memread`). The request is `mode 3, arg0 = N, arg1 = 0` from the existing `--src`/`--resume` surface; the CLI refuses `--resume` outside `0..2047` **before any device access** (R5.19/R5.21), and `--run` still requires `--i-understand-this-is-owner-gated` (R5.20). `MR_POOL_WORDS` becomes **9** inside `use_s1s_image()` (the same mechanism T-258/T-261 added), so the literal/branch scan and the tail check work on the new image; every other mode-specific check is gated on `S1SREAD`.

**The mode-3 sweep** is a new `sparse_sweep()` that `memread_sweep()` dispatches to **before** its existing body (`if S1SREAD and mode == 3: return sparse_sweep(...)`), so modes 0/1/2 execute exactly the code they executed before — verified by running the old and the new sweep on the same mode-0 and mode-1 captures and comparing labels, check names/flags, counts and sums (R5.10). The new sweep checks: counter = seed+n; `RES_STATE`; magic; the resume echo; the `L2[0]` shape and value; index range/monotonicity/≥ resume; the capacity; `RES_TOTAL ≥ pairs`; the `RES_NEXT` semantics; and — on a complete resume-0 round — `total == pairs` and `sum == Σ descriptors`. The T-260 measured entries are re-checked as **informational** checks (a difference is a finding, not a failure).

### 7.2 Hashes: the new mode, and every pre-existing pin

| CLI | SHA-256 | Under the patch |
|---|---|---|
| `--plan` | `649ba660…d01300` | byte-identical |
| `--plan --merged` | `b7cea08b…fbc3a` | byte-identical |
| `--plan --readout` | `48ed1b55…be7074` | byte-identical |
| `--plan --memread` | `57cd29a0…b69408` | byte-identical |
| `--plan --memread-b` | `ab236587…dcd199` | byte-identical |
| `--plan --memread-l1` | `a90068b0…3decab` | byte-identical |
| `--plan --memread-c --src 0x3f000b34 --len 0x160` | `160502a2…h4963c` | byte-identical |
| `--plan --memread-c --src 0x3f000000 --len 0x160` | `e86394de…ab298b` | byte-identical |
| `--check-image` | `a375d2e7…7e0157` | byte-identical |
| `--check-image --memread` | `b577f0d5…88c6c7` | byte-identical (454 B) |
| `--check-image --memread-b` | `61d3bafe…8bf629` | byte-identical (454 B) |
| `--check-image --memread-l1` | `066f4ae6…41175a` | byte-identical (455 B) |
| `--check-image --memread-c --src 0x3f000b34 --len 0x160` | `4f234fc2…8e19` | byte-identical (455 B) |
| **`--plan --memread-l1s --resume 0` (new)** | **`9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f`** | the mode-3 plan |
| **`--plan --memread-l1s --resume 1024` (new)** | **`a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa`** | the continuation plan |
| **`--check-image --memread-l1s` (new)** | **`ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8`** | `104 words, 416 B`, image sha `b139e2f1…`, `memread image checks PASS` |

The mode-3 plan installs at the **layout-B** placement (`code off=0x100e VA=0x40e4ef10`, 27 blocks) and the string `0x40e4e900` does not occur anywhere in it (R5.9a) — the layout-A address is not silently reintroduced.

### 7.3 The mode-3 request block the host writes at P1 (all other words zero)

| OUT+ | Field | Value | Meaning |
|---|---|---|---|
| `0x00` | `REQ_MAGIC` | `0x52455100` | "REQ\0" |
| `0x04` | `REQ_MODE` | `0x00000003` | mode 3 only |
| `0x08` | `ARG0` | `0x00000000` | **the resume index** (first round) |
| `0x0C` | `ARG1` | `0x00000000` | reserved, checksum-bound |
| `0x10` | `ARG2` | `0x00000000` | reserved, checksum-bound |
| `0x14` | `REQ_CHECK` | `0x5A5A5A5D` | `(3 + 0 + 0 + 0 + 0x5A5A5A5A)` |
| `0x20` | `COUNTER` | `0x5A5A0000` | the seed; the payload acts only when it equals `seed+1` |
| `0x40..0x1A0` | `DATA` | (zero) | 44 pair slots, zero-terminated |

### 7.4 The stub round

The real `_round_body_memread` is driven against a fake `0x1027` window whose merged pop models the observed writer and whose payload pop executes the **real image words** through the T-249 interpreter (R5.11–R5.18):

* layout B + the observed writer → **rc 0**; the payload pop ran **exactly once**; the payload's reads stayed inside the table plus one `L2[0]` read;
* the mode-3 sweep → **PASS**, 33 pairs, total 33, `RES_NEXT = 0x800`, `RES_SUM = Σ descriptors`;
* the round log carries the new mode-3 line (`post-payload sparse: total …, sum …, resume …, next …, desc …`);
* a wrong `RES_RESUME` → **ANOMALY**; an erased first pair → **ANOMALY** (the `total == pairs` and sum checks bite).

### 7.5 Amendment state (fallback path — the lead applies)

**State: STAGED, NOT APPLIED.** Because this session may not write `tools/` or `tests/`:

1. `python3 -I scripts/disassembly/t268_sparse_l1.py --emit-patch > t268.patch` produces the exact unified diff (11 hunks) for `tools/h12/sidc-payload.py`;
2. `patch -p1 < t268.patch` from the repo root (verified here) yields a tool **byte-identical** to `--emit-patched-tool`, and that tool passes the 13-invariant battery;
3. `--emit-stub` produces `tests/t268-sparse-l1-stub.py` (executed here, 8/8 PASS — §7.6);
4. the anchor text of all 11 hunks is reproduced verbatim in Appendix A, so the lead can also apply them by hand in the given order.

After the lead applies it, `t258_l1_read_payload.py --check` should still print its layered-state line (the T-261 layer detector requires `M2READ`/`MR2_IMAGE_WORDS`/`--memread-c`, all of which survive), and this script's R5.2 switches to the post-apply round-trip automatically (`reverse_hunks` + `apply_hunks`). **The lead must re-run the whole battery** — this task's R5.4 is that battery for the 13 pre-existing invocations.

### 7.6 The stub test (place at `tests/t268-sparse-l1-stub.py`)

`--emit-stub` prints the file; it was executed here against the patched copy and reported:

```
PASS  the pinned mode-3 image is the one installed  [b139e2f18f39a28f]
PASS  the round completes (rc 0)  [rc 0]
PASS  the payload pop executed the real image once  [1]
PASS  the payload's reads stayed inside the table plus one L2[0] read  [4097 reads]
PASS  the mode-3 sweep is PASS  [PASS]
PASS  33 pairs, total 33, RES_NEXT 2048  [33 pairs, count 33, next 0x800]
PASS  the round log carries the mode-3 sparse line
PASS  the installed image is unchanged after the round
ALL CHECKS PASS
```

The full file content is in Appendix B.

---

## 8. D7 — the pre-declared contract (travels with the round)

### 8.1 What the round is

One owner-approved round, one command: `--plan --memread-l1s --resume 0` → `--run --memread-l1s --resume 0 --i-understand-this-is-owner-gated` (plan hash `9319d56e…29c0f`). One merged pop under `0x40002740` and one payload pop under `0x40E4EF10`. The payload checks `TTBR0`/`TTBCR`, reads `L2[0]` at VA `0x3F006400`, requires `0x3F005415`, then scans all 2048 first-level entries and emits **(index, descriptor)** for every non-zero one from `resume = 0`, up to 44 pairs, and publishes `RES_COUNT`, `RES_SUM`, `RES_RESUME`, `RES_NEXT`, `RES_DESC`.

### 8.2 The abort clause (pre-declared; travels with every outcome)

> **If the runtime `L2` at `0x3F006400` does not hold a word that passes `(w & 0xFFFF0033) == 0x3F000011`, or if `VA 0x3F006400` is not mapped, the payload's pre-check `ldr` data-aborts inside the VFS/FreeNode callback.** The abort is taken at PL1/System with `VBAR = 0x40000000` filled; in practice this is an **unclean reboot** of the camera. **No persistent damage is expected**: the payload writes only the RAM output window `[0x40E4EB00,0x40E4ECA0)` (plus the header words it always writes), never touches the SD card or internal storage, and the `+0x890` hook slot and the output region are volatile RAM that a fresh boot re-initialises. The residual, unquantified risk is that the abort interrupts an unmount in flight, leaving the in-RAM FS state inconsistent for the remainder of that boot (a remount after the reboot re-reads the card). The tool restores the hook family and verifies it **before every reseat cue**, so an abort cannot leave a host pointer in the slot across a power cycle. If `L2[0]` is present but is anything other than the required descriptor, **no table read happens at all**: the payload returns `0xE3` with the word it saw in `RES_DESC`. The table scan itself cannot abort once the pre-check passes (§3.5).

### 8.3 The expected values (a mismatch is a **finding**, not a silent pass)

| Field | Expected | Consistent alternatives | A value outside these is a finding |
|---|---|---|---|
| `RES_STATE` | `1` | `0xE0`/`0xE1`/`0xE2`/`0xE3` are the declared refusals (below) | any other code |
| `RES_DESC` | `0x3F005415` (the builder's word, read live three times) | a word with type `01`, base `0x3F000000`, AP[1:0]≠00 and different S/TEX/C/B/AP[2]/XN bits — **accepted**; record it | a fault, another base, a non-large-page type, AP[1:0]=00 → `0xE3`, no table read |
| `RES_RESUME` | `0` (this round) | — | a value ≠ arg0 |
| `counter` | `0x5A5A0003` (seed+3, the remount pattern of F85–F88) | seed+n for the same n as the round's own pops | any other value |
| `RES_NEXT` | `0x800` **if** the table has ≤ 44 non-zero entries | a first-level index < 2048 = overflow → continue with that `--resume` | a value ≤ the last emitted index, or ≥ 2048 and ≠ `0x800` |
| `RES_COUNT` | **UNKNOWN** (this is the first look at the other entries) | if `RES_NEXT == 0x800`: `RES_COUNT == pairs` | if `RES_NEXT == 0x800` and `RES_COUNT != pairs`, or `RES_COUNT < pairs` |
| `RES_SUM` | **UNKNOWN** | if `RES_NEXT == 0x800`: `RES_SUM == Σ` the captured descriptors | a mismatch of that identity |
| the 33 pairs | must contain `L1[0x3F0] = 0x3F006401` and the 32 identity sections `0x4XX15406` (§33) | extra pairs are the **new evidence** (the rest of the map) | a *different* value at one of those 33 indices = the map changed |
| no pair with index < 0x10 | the §33 low-VA entries stay fault | — | a pair below `0x10` |

### 8.4 The outcome text

**PASS** — "One round, one payload pop. `counter = 0x5A5A0003` (seed+3, the remount pattern), `RES_STATE = 1`, `RES_MAGIC = "READ"`, `RES_RESUME = 0`, `RES_DESC` is the 64-KB large page at `0x3F000000` with PL1 access (normally exactly `0x3F005415`), and the 33 §33-measured descriptors (the `L1[0x3F0]` page table and the 32 identity sections) are reproduced with no entry below `L1[0x10]`. If `RES_NEXT = 0x800`, the capture is the **whole** non-fault map: `RES_COUNT` equals the number of pairs and `RES_SUM` equals their sum, so the payload has verified itself end-to-end and the table's other entries are the new evidence. The capture is byte-identical after the reseat, the code first/last blocks are unchanged at every check, the hook family is restored and verified before every reseat, and `EXIT=0`."

**PASS (continued)** — "`RES_NEXT` = a first-level index `< 2048`: the table has more than 44 non-zero entries. The 44 pairs and `RES_COUNT`/`RES_SUM` are recorded, and the next round is `--resume RES_NEXT` with the **same** image and plan (only the arg0 differs). `RES_COUNT` and `RES_SUM` must be **identical** in every round; a change means the table moved between rounds and is itself a finding."

**INCONCLUSIVE** — "The counter did not move (no freed node; the hook never ran), or it moved but `RES_STATE` stayed `0` (the payload ran on a non-first invocation), or the round returned `0xE1`/`0xE2` (the request, the resume bound or the measured gate differs from the design — the pre-state and the code blocks were verified before the pop). Re-plan the round and do **not** retry blindly; a `0xE2` means the live `TTBR0`/`TTBCR` is not the twice-measured value and the design must be re-derived from a fresh Stage-1 read."

**FAIL** — "Hang or reboot before the capture. Power-cycle; the state is volatile. Record the phase from the log (pre-pop / post-pop) and whether the reboot followed the payload pop. **The pre-declared abort risk (§8.2) is the expected cause if the reboot follows the pre-check `ldr`**: the runtime `L2` at `0x3F006400` is not the builder's table, or that VA is not mapped. No persistent damage is expected; the storage is untouched and the hook slot is RAM."

**ANOMALY** — "The counter moved and the result disagrees with the request: `RES_COUNT` ≠ the number of pairs on a complete resume-0 round, `RES_SUM` ≠ their sum, `RES_RESUME` ≠ the requested index, the magic missing, `RES_STATE = 0xE3` (the descriptor check refused the read — **`RES_DESC` then names the word that was found**, and **no table word was read**), pairs out of order or below the resume index, more than 44 pairs, the capture changed after the reseat, or a code first/last block changed at the merged pop. Stop, capture the numbers, do not run another pop."

**REFUSED** — "`RES_STATE = 0xE0`/`0xE1`/`0xE2`/`0xE3` with **zero table reads** (`0xE3` has exactly one read, the `L2[0]` pre-check). This is the payload refusing to scan because the request, the resume index or the mapping premise is not what the design requires. It is **not** an abort and **not** a delivery failure: it is the payload telling us which precondition failed, with `RES_DESC` naming the descriptor word for `0xE3`. Report it as a finding."

**Descriptor-shape and mapping-premise clause (must travel with every outcome):** "The captured pairs are the evidence, not a confirmation of the template. A pair whose descriptor does not decode as §2.2 describes is reported as a **finding**: e.g. a section whose base ≠ `index << 20` means the map is not the identity layout the §33 sample suggested; a page table at some index means that 1-MB region is subdivided (the next read would need the L2 table); a fault is simply absent (faults are not emitted). None of these is a silent pass."

**Acceptance gate for the H13 map question:** the dump answers "is PA 0 / a boot ROM / any low physical region reachable?" only after a round with `RES_NEXT == 0x800`. A partial dump is informative but not complete; do not conclude "unreachable" from a partial capture.

---

## 9. Corrections and residuals

### 9.1 What remains unresolved (all static)

1. **The table's entries outside the §33 sample are UNKNOWN** — the scan is the first look at them. The model table (33 non-zero entries, everything else zero) is an *assumption used to exercise the image*, not a prediction; the live `RES_COUNT`/`RES_SUM` are the measurement. Every number in §5/§6 that depends on the model is labelled as such.
2. **The runtime `L2[0]` word** is measured three times (`RES_DESC = 0x3F005415` in §34/§35 and once more in §35's second round) — this design re-checks it, so a future boot with a different word refuses with `0xE3` instead of reading.
3. **Concurrent modification of the table** during the scan is not expected (the table is built before the APP and the APP's builder is chip-rev gated), but it is not excluded. A torn scan is detectable: `RES_SUM` differs between rounds (R4.32) or the `total == pairs` identity fails. The payload does not lock the MMU tables; no such lock is known.
4. **The instruction bound is analytic, not cycle-accurate.** The core clock is not established by this task; §6 therefore states cycles/instructions and the harmlessness argument, not a measured duration.
5. **The 0-margin case does not arise**: the image is 416 B in a 432-B span. If a future revision grows past 432 B, the placement fails closed (R1.2/R1.3/P7) and the design must change, not the span.

### 9.2 A scoped correction to T-261 §3.5 (documentation only; no grade moves)

T-261 §3.5 (and §3.7.2) describe the `L2[0]` pre-check's own translation as using **"L2 index 6"**. Under a 64-KB large page the L2 index is `VA[19:16]`, not a 4-KB page number: `VA 0x3F006400` has `VA[19:16] = 0`, so the pre-check is governed by **L2 entry 0** — the same entry as the whole table — and the "indices 4 and 5" of that text are the 4-KB sub-pages `0x4000`/`0x5000`, not L2 indices. This design asserts the true index (R2.6: `(L2_VA >> 16) & 0xF == 0` and `(TABLE >> 16) & 0xF == 0`). The conclusion is unchanged and in fact tightened: the pre-check word and the entire scan live in the *same* 64-KB entry, so the pre-check is the read whose own translation depends on the word it returns — exactly the residual risk T-258 §3.5 declared, and the reason §8.2 keeps the abort clause.

### 9.3 Scoped negatives

* The literal/branch scan in the tool covers `L1READ`/`M2READ`/`S1SREAD` images only insofar as it decodes PC-relative `ldr` and `B`/`BL` in the image; it does **not** model computed branches. The image has none: Capstone finds 12 conditional branches (9 `bne`, 1 `bhs`, 1 `beq`, 1 `bhi`) and 4 unconditional `b`, and every target is inside the image (R1.11/R1.13).
* "The scan covers the whole live map" is scoped to **TTBR0 with `PD1=1`**, which is the measured configuration. If `TTBCR` were `0x20` (`PD1=0`, `N=0`) the map would be larger and the geometry different — the gate refuses (`0xE2`) rather than scanning the wrong 8 KB.
* No claim is made here about *what the extra descriptors mean* for H13 beyond "a non-fault entry at index `i` maps the 1-MB region `[i<<20, (i+1)<<20)`"; that decode is the payoff analysis after the round.

---

## 10. Reproduction

```sh
python3 -I scripts/disassembly/t268_sparse_l1.py              # 136 checks, full report
python3 -I scripts/disassembly/t268_sparse_l1.py --check      # failures + summary
python3 -I scripts/disassembly/t268_sparse_l1.py --no-clang   # if clang is unavailable
python3 -I scripts/disassembly/t268_sparse_l1.py --print-words
python3 -I scripts/disassembly/t268_sparse_l1.py --print-patch   # the 11 hunks, anchored text
python3 -I scripts/disassembly/t268_sparse_l1.py --emit-patch > t268.patch
python3 -I scripts/disassembly/t268_sparse_l1.py --emit-stub  > tests/t268-sparse-l1-stub.py
python3 -I scripts/disassembly/t268_sparse_l1.py --emit-patched-tool /tmp/sidc-payload.t268.py
python3 -I scripts/disassembly/t268_sparse_l1.py --decode 0x3F006401,0x40E15406
```

The script fails closed on the slice SHA-256/size and the index SHA-256; it rebuilds the image, re-derives the placement and the §33 anchors from the bytes and the committed capture, applies the amendment **in memory** and to temp copies (never to the repository's tool), runs the stub round with the real image words, and reads the tool and the capture read-only. It writes nothing outside a temp directory.

**Patch round-trip (verified here).**

```sh
mkdir -p /tmp/rt/tools/h12 && cp tools/h12/sidc-payload.py /tmp/rt/tools/h12/
python3 -I scripts/disassembly/t268_sparse_l1.py --emit-patch > /tmp/rt/t268.patch
(cd /tmp/rt && patch -p1 < t268.patch)                       # 11 hunks applied
python3 -I scripts/disassembly/t268_sparse_l1.py --emit-patched-tool /tmp/rt/expected.py
cmp /tmp/rt/expected.py /tmp/rt/tools/h12/sidc-payload.py    # byte-identical
```

**Hashes:** image `b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41` (104 words, 416 B); plan (resume 0) `9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f`; plan (resume 1024) `a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa`; new check-image `ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8`; script `a90f0e3aa9873b27d617c8b723712bbef6eba33604071781c7eee659c0d97b4d`.

---

## 11. Single best next experiment

**Apply the 11 hunks, re-run the battery, then propose to the owner the one round: `--plan --memread-l1s --resume 0` → `--run --memread-l1s --resume 0 --i-understand-this-is-owner-gated`** (plan hash `9319d56e…29c0f`). It returns, in one merged pop and one payload pop: the **complete non-fault first-level map** (33 pairs + whatever the unsampled entries hold, in one round if ≤ 44), the whole-table checksum and count (a fingerprint of the map, reusable across rounds), the governing `L2[0]` word, and a capture that verifies itself end-to-end when `RES_NEXT == 0x800`. That is exactly the evidence the H13 question ("is PA 0 / a boot ROM reachable?") needs, with the abort risk narrowed to one pre-check read (§8.2) and all five outcome texts fixed in advance (§8.4). If `RES_NEXT < 0x800`, the next round is the same image with `--resume RES_NEXT`; no new design, hash or approval class is needed. Do not combine it with any other payload or host file operation.

---

## 12. Proposed canonical changes (lead-only; nothing here is promoted)

1. **XHF-459 evidence link:** this report at its commit, the script, the two new plan hashes and the check-image hash, and the staged patch (`--emit-patch`) plus the stub test (`--emit-stub`); grade D1–D7 as in §1 (D6 PASS *staged*, with the 13 byte-identical pins).
2. **A note on the T-261 amendment's sweep:** the new mode dispatches to `sparse_sweep` **before** the existing body, so modes 0/1/2 keep their exact code path; the evidence is R5.10 (old vs new sweep on the same captures), not an assertion.
3. **The masking decision (§3.3)** as the standing rule for future TTBR0/TTBCR gates: TTBR0 masked to the N=1 base; TTBCR compared whole; justified by the fields the scan depends on and by three live rounds that passed the identical check.
4. **A correction record for the T-258 §3.1 wording (carried from T-261 §8.1) and the L2 shareability note (§8.2 there)** — already recorded; this report uses the corrected forms (`str r2,[r3,#0xfc0]`; no S bit at L2; `TEX[0]` under `TRE=0`).
5. **The Stage-4 proposal package:** the applied amendment, the plan hash re-pinned, §8.4's contract text with §8.2's abort clause, and the note that the round's command differs from §34/§35 only in the mode flag.

---

## Appendix A — the 11 hunks (anchored text; apply in order)

`--print-patch` regenerates exactly this text; each `-` line is the anchor (it occurs exactly once in the HEAD source) and the `+` lines are the replacement. `--emit-patch` emits the same change as a unified diff for `patch -p1`.

**hunk 1** — after `use_m2_image()`: the module constants, the 104-word image, the SHA pin and `use_s1s_image()` (the block is generated from the image, so it cannot drift from §2.2).

**hunk 2** — `_check_image_memread`, before `blocks = mr_install_blocks()`: under `S1SREAD`, require the image length, `S1S_PAIRS * 8 == MR_OUT_LEN - MR_DATA_OFF`, the N=1 8-KB table geometry, and that the scan is inside the pre-checked 64-KB page.

**hunk 3** — `    if L1READ or M2READ:` → `    if L1READ or M2READ or S1SREAD:` (the tail-literal structural check).

**hunk 4** — `MR_MODE_NAME` gains `3: "sparse L1 dump (all non-fault entries)"`.

**hunk 5** — `plan_memread`: allow mode 3 under `S1SREAD` in both guards and print the mode-3 header (`resume index N of 2047; table [0x3f004000, 0x3f006000); 44 pairs/round`).

**hunk 6** — insert `s1s_pairs()` and `sparse_sweep()` immediately before `def memread_sweep(`.

**hunk 7** — at the top of `memread_sweep`'s body (after its docstring): `if S1SREAD and mode == 3: return sparse_sweep(...)`.

**hunk 8** — argparse: `--memread-l1s` and `--resume` (int, default 0).

**hunk 9** — `main`: `--memread-l1s` implies `--memread-b`; after `use_m2_image()`, `if args.memread_l1s: use_s1s_image()`.

**hunk 10** — `main` mode selection: `if args.memread_l1s:` validates `0 <= args.resume < 2048` (refuses with rc 2) and sets `(3, args.resume, 0)`, before the `--memread-c` branch.

**hunk 11** — `_round_body_memread`: after the existing `post-payload result:` log, a mode-3 line `post-payload sparse: total …, sum …, resume …, next …, desc …`.

The full replacement text of hunks 1, 6 and the small ones is reproduced by `--print-patch` (254 lines total); the image words are §2.2, the new constants are:

```
S1SREAD = False
S1S_MODE = 3; S1S_ENTRIES = 2048; S1S_TABLE = 0x3F004000; S1S_TABLE_LEN = 0x2000
S1S_PAIR_WORDS = 2; S1S_PAIRS = 44
S1S_TOTAL_OFF = 0x28; S1S_SUM_OFF = 0x2C; S1S_RESUME_OFF = 0x34
S1S_NEXT_OFF = 0x38; S1S_RESUME_END = 0x800
S1S_IMAGE_LEN = 416
S1S_IMAGE_SHA256 = "b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41"
# use_s1s_image(): S1SREAD = True; the image/len/sha; MR_MAX_ENTRIES = 0; MR_POOL_WORDS = 9
```

## Appendix B — the stub test content

`--emit-stub` prints the file verbatim (it is 190 lines; the only substitution is the image SHA). Its two independent checks are: (a) the patched tool's installed image hashes to the pin, and (b) the real `_round_body_memread` completes and the mode-3 sweep is PASS on a fake window whose payload pop executes the real image words. The executed output is in §7.6.
