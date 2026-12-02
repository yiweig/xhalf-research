# T-261 — the mode-2 bounded-read payload (Phase A static design)

**Task:** T-261 (Linear `XHF-448`). **Status:** static, read-only, offline; **no live round is authorised by this task**. Nothing here is a promotion; the lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t261_bounded_read_payload.py` → **126/126 checks PASS** against the applied tool, exit 0 (exit 1 = a self-check failed; exit 2 = slice/index/dependency). Two consecutive runs are byte-identical. **Revision 2 (2026-12-01):** the tool amendment was applied by the lead (HEAD `7870f6f`); this revision adds the T-258 compatibility pin (T1–T3) and records the T-258 suite's layered-state correction in §8.4. The image, the plan hash and R1–R4/R6 are unchanged.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified every run); index SHA-256 `323f6ed0…22a5` (verified; no index query is used — every claim below is raw-byte level). `VA = 0x40000000 + file offset` (**PROVISIONAL**, inherited).
**Image (this task):** **106 words / 424 B**, entry **`0x40E4EF10`** (window offset `0x100E`, layout B), SHA-256 **`f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8`**, hand encoder == clang byte for byte. The new tool plan hash is **`160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c`** (`--plan --memread-c --src 0x3f000b34 --len 0x160`).
**Inputs:** the T-261 brief; T-249 and `scripts/disassembly/t249_memory_read.py` (the encoder, the interpreter, the request/result header); T-252/T-255/T-256/T-257 (the placement arc and F87); T-258/T-259 (the image-constant pattern, the post-apply-aware amendment style); **F88 (XHF-447 / T-260)** — the measured L1 read, the capture `research/captures/l1read-stage2-capture-2026-12-01.txt`, and the runbook decode (§31–33 of `research/runbooks/h12-live-session-log.md`); F72/XHF-431 (the refuted low-VA alias); `tools/h12/sidc-payload.py` at HEAD (unmodified, 125,094 B, with the T-258 rev-2 `--memread-l1` amendment applied).
**Bounds kept:** no device/USB/camera operation; no extraction; **no edit to `tools/h12/sidc-payload.py`** (the amendment is **specified only**); no write to `firmware/original/`; no Linear/Notion write; no legacy repository access; no write below window offset `0x400`.

---

## 0. Answer in one paragraph

A mode-2 image that fits the F87-proven 432-B layout-B span exists, at the *same* entry and with the *same* output region, and it does something the mode-1 image did not: **it verifies the mapping before it reads the target**. The design answer to the address-trust question is **(b) with a precondition**: the image accepts a host `src`/`len` only inside the F88-measured 64-KB Normal WB large page at `0x3F000000` (6 words of unsigned range arithmetic: both 4-aligned, `len <= 0x160`, `src - 0x3F000000 < 0x10000`, `(src - 0x3F000000) + len <= 0x10000`), **and before the first target read it reads `L2[0]` at VA `0x3F006400` and requires the 64-KB large-page descriptor `0x3F005415` (type `01`, base `0x3F000000`, AP[1:0]=`01`)** — the word the reachable builder writes into all 16 entries of the group, so that after the check *every* address in the page is governed by a descriptor the payload has just seen. The first round reads **`[0x3F000B34, 0x3F000C94)` = 0x160 B = 88 words**, the whole data area, into the unchanged output `[0x40E4EB00, 0x40E4ECA0)`; one image then serves the whole Stage-3 page-read program (the 0x674-byte blob at `0x3F000000` in four 0x160 B rounds plus a tail, the magnitude byte at `0x3F000B34`, and the `L2[0]` word itself at `0x3F006400`). The image is 424 B (8 B span margin, 0x30 B clear of object 1's `+0x400` block), keeps the proven skeleton (counter guard, saved `r0`/`r1`, request parse, result block, `ldr pc` tail), writes only `r0-r3`/`r12` and no stack, and refuses with `0xE0/0xE1/0xE2/0xE3` before the corresponding read; a refusal at `0xE3` is self-diagnosing because the payload records the descriptor word it saw at `OUT+0x3C` (`RES_DESC`) *before* it compares it. The residual risk is one read, not 88: if the runtime `L2` is not the builder's, the **pre-check** read can data-abort (unclean reboot, no persistent damage) — the T-258 §3.5 class, now narrowed from "the target's own quarter is unverified" to "the table word that governs the target is verified first". The seven sealed tool hashes and the four check-image invariants are byte-identical under the specified amendment; the new plan hash is recorded.

---

## 1. Grades

| Req | Check | Grade | One line |
|---|---|---|---|
| **R1** | The image | **PASS** | 106 words / **424 B** at `0x40E4EF10`, end `0x40E4F0B8` (off `0x11B6`); span 432 B → **8 B margin**; 0x30 B to the `+0x400` block; skeleton kept; **only mode 2** accepted; hand == clang byte for byte; two simulated mutations change behaviour; placement invariants reproduced (P1–P7) with the layout-A and T-249-output negative controls (P8–P9). |
| **R2** | The read path | **PASS** (static, with the measured F88 anchors) / **CONDITIONAL** (the runtime `L2[0]` word) | The reachable builder's chain re-derived from the slice: `L1[0x3F0]=0x3F006401` → coarse table at `0x3F006400` (domain 0) → **all 16 entries `0x3F005415`** → a 64-KB large page at `0x3F000000`, identity, **PL1 RW, XN=0, Normal WB-WA**. F88 measured the L1 word, the gate (`TTBR0 0x3F00404A`, `TTBCR 0x21`) and four successful reads inside that page. The payload closes the one unmeasured step (`L2[0]`) at runtime before the target read; the abort clause is pre-declared (§3.6). |
| **R3** | The copy semantics | **PASS** | Data area `0x1A0 - 0x40 = 0x160 = 352 B = 88 words`; the T-249 `0x540` does not fit (superseded) and the tool's `0x140` chunk is a subset; word copy (`ldr r2,[r1],#4` / `str r2,[r0],#4`), end-exclusive unsigned loop, `RES_SUM` accumulated over exactly the copied words, `RES_COUNT` derived from the destination cursor. |
| **R4** | The contract model | **PASS** (model) | Counter `seed+n` (n=3 on the remount pattern), `RES_STATE=1`, `RES_COUNT=88`, `RES_SUM` over the 88 words, `RES_DESC=0x3F005415`, the echoes; `n=0/1/2/3` executed; refusals `0xE0/0xE1/0xE2/0xE3` each with the read-count the design predicts. |
| **R5** | The tool amendment (specified) | **PASS** | **Nine** anchored hunks; the **seven** sealed hashes byte-identical; the **four** check-image invariants byte-identical (`b577f0d5`, `61d3bafe`, `066f4ae6`, and the default `a375d2e7`); new plan hash `160502a2…963c`; stub rc 0 / rc 0 / mutation rc 115; the CLI refuses an out-of-model `--src`/`--len`; the script verifies the pre-apply, the post-apply **and** the layered (T-258 + T-261) state, and the T-258 suite is pinned green against the layered tool (T1–T3, §8.4). |
| **R6** | The contract wording | **PASS** (text in §7) | PASS / INCONCLUSIVE / FAIL / ANOMALY with the abort clause, plus the honest content note: the bytes at `0x3F000B34` are **not in the slice**, the read is the first look, and a descriptor or mapping-premise mismatch is a finding. |

---

## 2. R1 — the image

### 2.1 Layout and the exact end

| Item | Value |
|---|---|
| Entry `A` | `0x40E4EF10` (layout B, object 1 + `0x228`; window offset `0x100E`, `0x100E mod 4 = 2`) |
| Image | **106 words = 424 B = `0x1A8`**, `[0x40E4EF10, 0x40E4F0B8)` |
| End | VA `0x40E4F0B8`, window offset **`0x11B6`** |
| Span | `[0x40E4EF10, 0x40E4F0C0)` = **432 B = 27 × 16-B blocks**, end offset `0x11BE` |
| Span margin | **8 B** (two words; the tool zero-pads to 27 blocks) |
| Upper object boundary | object 1's `+0x400` block at `0x40E4F0E8` → **0x30 B** clear of the image end |
| Lower boundary | object 1's short-name field ends `0x40E4EEF8` → the span starts **0x18 B** above it |
| Output | unchanged: `[0x40E4EB00, 0x40E4ECA0)` (26 blocks, data at `+0x40`, 352 B capacity) |
| Pool | 10 words at `0x40E4F090`; the tail's inline word is at word 95 |

Word index → VA (`0x40E4EF10 + 4·i`): `entry` 0 → `0x40E4EF10`; mode check 14 → `0x40E4EF48`; request args 16 → `0x40E4EF50`; args/alignment 27 → `0x40E4EF7C`; page-model check 32 → `0x40E4EF90`; MMU gate 40 → `0x40E4EFB0`; `L2[0]` pre-check 49 → `0x40E4EFD4`; copy setup 57 → `0x40E4EFF4`; `cp_loop` 60 → `0x40E4F000`; `cp_done` 66 → `0x40E4F018`; `count` 69 → `0x40E4F024`; `bad` 82 → `0x40E4F058`; `badargs` 84 → `0x40E4F060`; `badtab` 86 → `0x40E4F068`; `badmap` 88 → `0x40E4F070`; `store` 89 → `0x40E4F074`; `tail` 91 → `0x40E4F07C`; pool 96 → `0x40E4F090`.

### 2.2 The image words (little-endian, word 0 = `0x40E4EF10`)

```
0xE59FC178 0xE58C0018 0xE58C101C 0xE59C3020 0xE2833001 0xE58C3020
0xE59F2164 0xE1530002 0x1A000051 0xE59C3000 0xE59F2158 0xE1530002
0x1A000044 0xE59C0004 0xE3500002 0x1A000041 0xE59C1008 0xE59C200C
0xE59C3010 0xE0833001 0xE0833002 0xE0833000 0xE59F012C 0xE0833000
0xE59C0014 0xE1530000 0x1A000036 0xE3110003 0x1A000036 0xE3120003
0x1A000034 0xE3520E16 0x8A000032 0xE59F0104 0xE0413000 0xE3530801
0x2A00002E 0xE0833002 0xE3530801 0x8A00002B 0xEE123F10 0xE59F00E8
0xE0033000 0xE59F00E4 0xE1530000 0x1A000027 0xEE123F50 0xE3530021
0x1A000024 0xE2803B09 0xE5930000 0xE58C003C 0xE59F30C4 0xE0003003
0xE59F00C0 0xE1530000 0x1A00001E 0xE0813002 0xE28C0040 0xE3A0C000
0xE1510003 0x2A000003 0xE4912004 0xE4802004 0xE08CC002 0xEAFFFFF9
0xE1A0200C 0xE59FC06C 0xE58C202C 0xE040300C 0xE2433040 0xE1A03123
0xE58C3028 0xE59C1008 0xE58C1034 0xE59C200C 0xE58C2038 0xE59F2068
0xE58C2030 0xE3A02001 0xE58C2024 0xEA000008 0xE3A020E0 0xEA000004
0xE3A020E1 0xEA000002 0xE3A020E2 0xEA000000 0xE3A020E3 0xE58C2024
0xEAFFFFFF 0xE59C0018 0xE59C101C 0xE59FF000 0xE320F000 0x4005B90C
0x40E4EB00 0x5A5A0001 0x52455100 0x5A5A5A5A 0x3F000000 0xFFFFE000
0x3F004000 0xFFFF0033 0x3F000011 0x52454144
```

Words 96–105 are the pool `OUT(0x40E4EB00), SEED+1(0x5A5A0001), "REQ\0", SALT, PAGE(0x3F000000), MASK(0xFFFFE000), TTB(0x3F004000), DMASK(0xFFFF0033), DEXP(0x3F000011), "READ"`; word 95 is the tail literal `0x4005B90C`. The pool is in order of first use, which is also clang's order — that is what makes the two encoders agree without a reordering pass.

### 2.3 The skeleton that was kept

The first nine words are the T-249 entry, unchanged in shape: `ldr r12,=OUT`; `str r0,[r12,#0x18]`; `str r1,[r12,#0x1C]`; `ldr r3,[r12,#0x20]`; `add r3,#1`; `str r3,[r12,#0x20]`; `ldr r2,=0x5A5A0001`; `cmp r3,r2`; `bne tail`. The request header (`0x00` magic, `0x04` mode, `0x08/0x0C/0x10` args, `0x14` checksum, `0x18/0x1C` saves, `0x20` counter, `0x24` state, `0x28` count, `0x2C` sum, `0x30` magic, `0x34/0x38` echoes) and the `tail` (`ldr r0,[r12,#0x18]`; `ldr r1,[r12,#0x1C]`; `ldr pc,[pc,#0]`; `nop`; `.word 0x4005B90C`) keep the T-249 offsets, so the tool's pre-state builder and sweep need no new header layout. **One field is new: `0x3C`, which T-258 §4 recorded as reserved/unused, now carries `RES_DESC`** (the descriptor the payload read and checked).

Only `r0-r3` and `r12` are written; there is **no stack instruction** and **no write to `r4-r11`/`sp`/`lr`** (Capstone over the instruction stream, R1.9). The image contains exactly one absolute pointer to itself (`OUT`, twice) and one to the span table's successor — the pool; the tool pins `A`, and the hash covers the pool.

`r12` is used twice for different things, and the image says so explicitly (R1.10): it is `OUT` at entry, becomes the **checksum accumulator** in the copy loop (`add r12,r12,r2`), and is reloaded from the pool at `cp_done` before the result block is written.

### 2.4 Two independent encoders, and the mutations

The hand encoder (the T-249 `enc_*`/`assemble` functions, with `and_reg` added by delegating to `enc_dp_reg("and",…)`, and the ORR/mov-register forms emitted as `word` with the T-249 primitive) and clang (`-target armv7-none-eabi`) produce **byte-identical** 424 B (R1.18: `clang sha f394cb07…`). Clang resolves every literal by label, so it computes the PC-relative displacements itself; the hand path is additionally verified by recomputing each site's target from the encoded stream (R1.15) and every branch target from Capstone (R1.16).

Two mutations are **simulated with the real interpreter**, not merely word-pinned:

* replace `bne tail` with a no-op and pass a second invocation (counter = seed+5): the mutated image **re-captures** (`RES_STATE=1`, `RES_COUNT=88`) — the guard is load-bearing (R1.19);
* narrow `cmp r0,#2` to `cmp r0,#1` and pass a mode-1 request: the mutated image **accepts it** (`RES_STATE=1`), while the unmutated image refuses with `0xE0` (R1.20/R1.21).

### 2.5 The placement invariants (positive control) and the negative controls

Reproduced from the slice bytes (R1 P1–P9): the writer store `0xE5C23200` (`strb r3,[r2,#0x200]`) at `0x40034DE4`; the object bases `VFS 0x40E4E8A0`, `OBJ0 0x40E4E8B8`, `OBJ1 0x40E4ECE8` from the `FUN_4005c3b4` literals; the 0x430 stride; the observed live write at `OBJ0+0x200`; the span `0x18 B` above `OBJ1+0x210` and `0x28 B` below `OBJ1+0x400`; the output region between the writer field and the sentinel. Negative controls: the layout-A span `0x40E4E900..0x40E4EAB0` **does** intersect object 0's long-name buffer (the F71 exposure), and the T-249 output `[0x40E4ED00,0x40E4F100)` **does** intersect object 1's name field and `+0x400` block.

---

## 3. R2 — the read path, and the address-trust decision

### 3.1 The decision: (b) with a precondition, not (a), and never (c)

The three options in the brief are not equal, because they differ on two axes: *can a host word reach an arbitrary address* (injection) and *is the mapping premise verified before use* (inference).

| Option | Host address reaches the payload | Mapping verified before the target read | One image per target | Verdict |
|---|---|---|---|---|
| (a) baked target, one image per target | no | no — a baked address is still only an *inference* until an L2 word is read | yes (a new image, hash, plan and tool mode per target) | safe against injection, but **strictly weaker** than (b)+pre-check on the mapping axis |
| **(b) range-checked host src/len** | yes, but confined to `[0x3F000000,0x3F010000)` by 6 words of unsigned arithmetic | **yes — the image reads `L2[0]` and requires `0x3F005415` before the first target read** | no — one image serves the whole Stage-3 program | **chosen** |
| (c) free host src/len | yes, anywhere | no | no | **refused**: the F72 lesson (an unchecked address data-aborts the camera) |

The decisive point is that **(a) does not remove the inference**: a baked `0x3F000B34` is exactly as unverified as a host-supplied one until the governing `L2` descriptor has been read. Baking buys injection-safety that (b) already has (the range check is total over the model), and pays for it with an image/hash/plan per target — while the Stage-3 program needs the same page at five or more offsets (the 0x674-byte blob, the magnitude byte, the table word). (b) is therefore chosen, **plus** the one read that upgrades "measured page" from an inference about the page to a fact about the descriptor that governs *this* address. That is why the image is not a plain (b): `L2[0]` is read and checked first.

### 3.2 What the payload checks, exactly (in order, before each action)

| # | Check | Words | Refusal | What it rules out |
|---|---|---|---|---|
| 1 | first invocation: `counter+1 == SEED+1` | 9 | — (tail) | a second run doing the request again |
| 2 | `REQ_MAGIC == "REQ\0"` | 4 | `0xE0` | an unprepared output region |
| 3 | `mode == 2` exactly | 3 | `0xE0` | a mode-0/1 request against the wrong image |
| 4 | `mode + src + len + arg2 + SALT == REQ_CHECK` | 11 | `0xE0` | a torn/partial request; binds `arg2` (reserved) |
| 5 | `src & 3 == 0`, `len & 3 == 0` | 4 | `0xE1` | a misaligned word copy |
| 6 | `len <= 0x160` (unsigned) | 2 | `0xE1` | a copy beyond the 88-word data area |
| 7 | `0 <= src - 0x3F000000 < 0x10000` (unsigned; the subtraction wraps) | 4 | `0xE1` | any address outside the measured page, **including every address below it** (the F72 low-VA shape) |
| 8 | `(src - 0x3F000000) + len <= 0x10000` (unsigned) | 3 | `0xE1` | a copy that would leave the page at the top |
| 9 | `TTBR0 & 0xFFFFE000 == 0x3F004000` | 6 | `0xE2` | reading `0x3F006400` through a different table |
| 10 | `TTBCR == 0x00000021` | 3 | `0xE2` | TTBR0 walks disabled / a different VA split |
| 11 | **read `L2[0]` at VA `0x3F006400`**, record it at `OUT+0x3C`, then require `(w & 0xFFFF0033) == 0x3F000011` | 8 | `0xE3` | a fault descriptor, a different 64-KB base, a non-large-page type, AP[1:0]≠01 |
| 12 | copy `[src, src+len)` → `OUT+0x40`, accumulate the sum | 9 | — | — |
| 13 | `RES_COUNT = (dest_end - OUT - 0x40)/4`; echoes; `RES_MAGIC`; `RES_STATE=1` | 16 | — | — |

Total 96 instruction words + 10 pool words. The descriptor is stored **before** it is compared (R1.24), so a `0xE3` refusal always carries the word that caused it in `RES_DESC`.

### 3.3 The chain, from the slice bytes (all words absolute source bytes; VA `= 0x40000000 + offset`)

* `0x4000111C ldr r2,=0x3F006401` (pool `0x40001148`), `0x40001120 ldr r3,=0x3F004000` (pool `0x40001134`), `0x40001124 str r2,[r3,#0xFC0]` → **`L1[0x3F0] = 0x3F006401`**.
* `0x400010E8 mov r3,#0`; `0x400010EC add r2,r3,#0x3F000000`; `0x400010F0 add r3,#4`; `0x400010F4 add r2,r2,#0x6400`; `0x400010F8 cmp r3,#0x40`; `0x400010FC str r1,[r2]` (`imm12 = 0`, i.e. store to `[r2]`, with `r2 = 0x3F000000 + r3_prev + 0x6400`); `0x40001100 bne 0x400010EC`. With `r3_prev = 0,4,…,0x3C` this writes **`PA 0x3F006400 … 0x3F00643C`**, i.e. **all 16 entries** of the coarse table, with `r1 = pool 0x4000113C = 0x3F005415`.
* The loop target is `0x400010EC` (`0x1AFFFFF9` at `0x40001100`: `0x40001100 + 8 − 0x1C`), not `0x400010F0`; entry 0 *is* written (the store uses `r3` before the increment). R2.1–R2.3 recompute this from the raw words and the pool.

Descriptor decodes (R2.5–R2.7):

| Word | Decode |
|---|---|
| `L1[0x3F0] = 0x3F006401` | coarse **page table**, base `0x3F006400`, **domain 0** |
| `L2[0..15] = 0x3F005415` | **64-KB large page**, base `0x3F000000` (identity), **AP[1:0]=01 → PL1 RW**, **XN=0**, TEX/C/B `101/0/1` → Normal, outer WB-WA / inner WB-WA, shareable via TEX[0]=1 (T-226; there is **no S bit at L2** — bits[31:16] are the base) |
| alternative `0x3F015406` | identity **section**, same rights (the Boot-ROM shape) |

Because all 16 entries carry the same word, both readings of the 64-KB group (the hardware consults the accessed entry, or the group base) give **the same mapping** — the ambiguity is immaterial here (R2.8). `VA 0x3F000B34` → L2 index 0, offset `0x0B34` → **PA `0x3F000B34`** (R2.9).

### 3.4 The measured anchors (F88, re-read from the committed capture by the script)

* `research/captures/l1read-stage2-capture-2026-12-01.txt`: 26 blocks, `RES_COUNT = 50`, `RES_SUM = 0x9F0C38C7` **(recomputed over `DATA[0..50)` and equal)**, `DATA[16] = 0x3F006401` (**`L1[0x3F0]` exactly as the slice says**), `DATA[49] = DATA[31] = 0x40E15406` (the window's own section, T-218's computed word now measured) (R2.10–R2.13).
* The same round read `VA 0x3F004000..0x3F00507F` — **four separate 4-KB quarters inside the very 64-KB page that contains the target** — and the camera completed with `EXIT=0` (R2.14).
* The gate (`TTBR0 0x3F00404A`, `TTBCR 0x21`) is recorded in the runbook decode (§31–33 of `research/runbooks/h12-live-session-log.md`) and was reproduced byte-identically across F86/F87/F88 (R2.15).

### 3.5 Why the reachable addresses cannot abort — and the one that can

* The image's own instruction and literal fetches are in the `0x40E` window, whose section descriptor `0x40E15406` was **measured** in F88 and whose executability is a measured fact; the install/read-back of the 27 blocks is the F87/F88 proven part.
* The `L2[0]` pre-check reads `VA 0x3F006400`. Its own translation uses **L2 index 6** of the same table — an entry written by the same 16-iteration loop as the measured indices 4 and 5. This read is therefore *supported by measurement plus an identical-loop argument*, not measured itself.
* **After the pre-check returns `0x3F005415`, every address in `[0x3F000000, 0x3F010000)` is governed by a descriptor the payload has just seen**: type `01`, base `0x3F000000`, AP[1:0]=`01`, so the copy is an identity-mapped, PL1-readable, non-execute-never Normal read and **cannot fault**. The range arithmetic (§3.2 rows 7–8) guarantees the copy never leaves that page, including from below: an `src` under `0x3F000000` makes `src − PAGE` wrap to ≥ `0xFFFFFxxx`, which fails the `< 0x10000` test (R2.16 sweeps the boundary, including `0x3EFFFFC0`, the closest pre-page alias).
* **The one read that can still abort is the pre-check**, and only if the runtime `L2` is not the builder's fill. That is a strict narrowing of the T-258 §3.5 risk: previously the *target's own quarter* was unverified; now a read inside the page proves the governing descriptor, and the target is read only after that proof. If the pre-check's own quarter (index 6) were unmapped while indices 4/5 were mapped, the pre-check faults — the same class, one read earlier.

### 3.6 The abort clause (pre-declared; travels with every outcome)

> **If the runtime `L2` at `0x3F006400` does not hold `0x3F005415`, or if `VA 0x3F006400` is not mapped, the payload's pre-check `ldr` data-aborts inside the VFS/FreeNode callback.** The abort is taken at PL1/System with `VBAR = 0x40000000` filled; in practice this is an **unclean reboot** of the camera. **No persistent damage is expected**: the payload writes only the RAM output window `[0x40E4EB00,0x40E4ECA0)` (plus the three header words it always writes), never touches the SD card or internal storage, and the `+0x890` hook slot and the output region are volatile RAM that a fresh boot re-initialises. The residual, unquantified risk is that the abort interrupts an unmount in flight, leaving the in-RAM FS state inconsistent for the remainder of that boot (a remount after the reboot re-reads the card). The tool restores the hook family and verifies it **before every reseat cue**, so an abort cannot leave a host pointer in the slot across a power cycle. If `L2[0]` is present but is anything other than the required descriptor, **no target read happens at all**: the payload returns `0xE3` with the word it saw in `RES_DESC`.

### 3.7 What remains unresolved about R2

1. **The runtime `L2[0]`** — the pre-check is the test; the static chain is the slice's builder and the live L1 word agrees with it exactly, but the L2 word itself is Boot-ROM/loader territory and was never read (the F88 round read only L1). This is why the image checks it.
2. **The pre-check's own VA (`0x3F006400`, index 6)** is not one of the four measured quarters (indices 4 and 5 were). The identical-loop argument is strong, not conclusive.
3. **The content of `0x3F000B34`** is unknown (§7.4). The round is the first look.

---

## 4. R3 — the copy semantics

| Item | Value | Evidence |
|---|---|---|
| Output region | `[0x40E4EB00, 0x40E4ECA0)`, 416 B = 26 × 16-B blocks, unchanged | R1.13, P6 |
| Data area | `OUT+0x40 … OUT+0x1A0` | `MR_DATA_OFF = 0x40` |
| **Capacity** | `0x1A0 − 0x40 = 0x160 = 352 B = 88 words` | R3.1 |
| Image `len` bound | `cmp r2,#0x160` (`0xE3520E16`) `bhi badargs` | R3.3 |
| The T-249 `0x540` | 1344 B > 352 B: **does not fit**, it belonged to the 584-B/`0x5xx`-output layout | R3.2 |
| The tool's `MR_CHUNK = 0x140` | 320 B, a **subset** of the capacity; the new mode uses the full `0x160` | R3.2 |
| Copy granularity | word only: `ldr r2,[r1],#4` / `str r2,[r0],#4`; no `ldrb`/`ldrh` anywhere | R3.4 |
| Loop form | `cmp r1,r3` / `bhs cp_done` — unsigned, **end-exclusive**, `r3 = src + len` | R3.5 |
| Checksum coverage | accumulated in the copy loop (`add r12,r12,r2`), stored once after it: **exactly the copied words**, never the header | R3.6 |
| Count semantics | `RES_COUNT = (dest_end − OUT − 0x40)/4` — derived from the **destination cursor**, i.e. from what actually happened, not from the request | R3.7 |
| Echo semantics | `RES_ARG0 = src` (bytes), `RES_ARG1 = len` (bytes); `RES_COUNT` is words — stated, not implied | R3.8 |
| `len = 0` | inside the image's safety envelope (no-op, count 0); the tool CLI refuses `len < 4` and the sweep's `count >= 1` check flags it | R4.23 |

---

## 5. R4 — the contract model, and what the script executes

The script runs the **real image words** in the T-249 interpreter against a two-region model: the `0x1027` window (keyed by window offset) and the F88 page (keyed by VA, with `L2[0]` at `0x3F006400` and 88 words at the target). A read of a word the model does not hold raises — that is the honest "absent word" FAIL mode.

| # | Expectation | Result |
|---|---|---|
| R4.1 | n=1: completes; `RES_COUNT=88`; `RES_SUM` = the model sum; `RES_MAGIC`; echoes `0x3F000B34`/`0x160` | PASS (`state 1`, `count 88`, `sum 0x8F000EF4` — a **model** value, not a prediction) |
| R4.2 | the data area holds exactly the 88 requested words, in order | PASS |
| R4.3 | `RES_DESC = 0x3F005415` | PASS |
| R4.4 | `counter = seed+1`; `r0`/`r1` restored | PASS |
| R4.5 | n=0: only the counter and the saves move; **no page read**, no result block | PASS (`RES_STATE` stays 0) |
| R4.6 | n=2, n=3: counter advances, result not rewritten | PASS |
| R4.7–R4.9 | mode 1 / bad checksum / bad magic → `0xE0`, **zero page reads** | PASS |
| R4.10–R4.13 | misaligned `src`; `len` over capacity; `src` below the page (`0x3EFFFFC0`); a copy leaving the page → `0xE1`, **zero page reads** | PASS |
| R4.14–R4.15 | moved `TTBR0`; changed `TTBCR` → `0xE2`, **zero page reads** | PASS |
| R4.16–R4.18 | `L2[0] = 0`; `0x3F000001` (AP=00); `0x3F015415` (other base) → `0xE3`, **exactly one read (`0x3F006400`)** and `RES_DESC` = the offending word | PASS |
| R4.19 | an absent `L2[0]` word raises at the first read | PASS (the pre-declared FAIL shape) |
| R4.20–R4.21 | `len = 4` and `len = 0x160` at the page end complete (counts 1 and 88) | PASS |
| R4.23 | `len = 0` completes as a no-op (count 0, sum 0) | PASS |

**What the live round must show** (declared before the round; none of it is inferred here): `counter = 0x5A5A0003` (n=3, the remount pattern of F85–F88), `RES_STATE = 1`, `RES_MAGIC = "READ"`, `RES_COUNT = 88`, `RES_SUM` = the host's own sum over the 88 captured words, `RES_ARG0 = 0x3F000B34`, `RES_ARG1 = 0x160`, `RES_DESC = 0x3F005415` (or a documented variant), and the whole capture byte-identical across the post-reseat re-read.

**The sweep for mode 2** (specified in hunk 6): the five generic checks the tool already has (`counter = seed+n`, `RES_STATE=1`, `RES_MAGIC`, `RES_COUNT = arg1//4`, `RES_SUM` over the captured data, echoes) **plus** three added ones: `RES_DESC` is a 64-KB large page at `0x3F000000` with PL1 access (hard), `RES_DESC == 0x3F005415` (informational — a different-but-valid word is a finding, not a failure), and `count >= 1` (hard).

### The request block the host writes at P1 (all other words zero)

| OUT+ | Field | Value | Meaning |
|---|---|---|---|
| `0x00` | `REQ_MAGIC` | `0x52455100` | "REQ\0" |
| `0x04` | `REQ_MODE` | `0x00000002` | mode 2 only |
| `0x08` | `ARG0` | `0x3F000B34` | `src` (the F72-re-pointed target) |
| `0x0C` | `ARG1` | `0x00000160` | `len` in bytes (352 = 88 words) |
| `0x10` | `ARG2` | `0x00000000` | reserved, **checksum-bound** |
| `0x14` | `REQ_CHECK` | `0x995A66F0` | `(2 + 0x3F000B34 + 0x160 + 0 + 0x5A5A5A5A)` |
| `0x20` | `COUNTER` | `0x5A5A0000` | the seed; the payload acts only when it equals `seed+1` |
| `0x40..0x1A0` | `DATA` | (zero) | 88 words of capture |

---

## 6. R5 — the tool amendment (specified, **not applied**)

### 6.1 What the amendment is

`tools/h12/sidc-payload.py` is untouched (the script only reads it; R5.0). The amendment is **nine anchored hunks**; `--print-patch` emits exactly this text (reproduced in the appendix below). It is built on top of the T-258 rev-2 state at HEAD (the tool already carries `L1READ`/`--memread-l1`), so the baseline used for the pre-apply hash comparison is HEAD itself and the post-apply baseline is rebuilt by reverse-applying the nine hunks (R5.2/R5.2a).

**New opt-in mode:** `--memread-c` (implies `--memread-b`, which implies `--memread`), i.e. the mode-2 image at the layout-B placement with the layout-B output. The request is `mode 2, arg0 = src, arg1 = len` from the existing `--src`/`--len` surface, validated by the tool against the same page model before any device access (hunk 9). One module constant, `MR_POOL_WORDS`, tells `_check_image_memread` how many literal-pool words to skip (**6** / **8** / **10** for the three images), and hunk 4 uses it for the literal-target bound — the T-249 image's pool is 6 words and every one of its literal loads lands in `[end−0x18, end)`, so its check output is unchanged (verified: the four check-image hashes hold).

**Hashes (all verified by running patched copies as real CLIs, R5.6/R5.22–R5.27):**

| CLI | SHA-256 | Under the patch |
|---|---|---|
| `--plan` | `649ba660…1300` | byte-identical |
| `--plan --merged` | `b7cea08b…1cfbc3a` | byte-identical |
| `--plan --readout` | `48ed1b55…7074` | byte-identical |
| `--plan --memread` | `57cd29a0…69408` | byte-identical |
| `--check-image` | `a375d2e7…0157` | byte-identical |
| `--plan --memread-b` | `ab236587…d199` | byte-identical |
| `--plan --memread-l1` | `a90068b0…3decab` | byte-identical |
| **`--plan --memread-c --src 0x3f000b34 --len 0x160` (new)** | **`160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c`** | the mode's plan (380 lines; 27 code + 26 output writes) |

| `--check-image` path | SHA-256 | Under the patch |
|---|---|---|
| `--memread` | `b577f0d5…c6c7` | byte-identical (454 B) |
| `--memread-b` | `61d3bafe…f629` | byte-identical (454 B) |
| `--memread-l1` | `066f4ae6…175a` | byte-identical (455 B) |
| `--memread-c` (new) | printed image `106 words, 424 B`, `f394cb07…3f03`, `memread image checks PASS` | new |

**Stub round** (the real `_round_body_memread`, a fake `0x1027` window, the **real image executed** at the payload pop, R5.17–R5.21): layout B + the observed writer (`"USBSTR.TXT\0"` at `0x40E4EAB8`) → **rc 0**; layout B + a 200-character long name at object 0 → **rc 0**, `RES_COUNT = 88`, `RES_SUM = 0x8F000EF4`, `RES_DESC = 0x3F005415`; the mutation (the same round with the code at the superseded `0x40E4E900`, inside object 0's long-name buffer, plus the 200-character name) → **rc 115** (the post-merged-pop code check sees the smash); a target outside the page → the image check fails. The CLI refuses `--src 0x3F020000` and `--len 0x200` with rc 2 before any device access (R5.28/R5.29), and `--run --memread-c` still refuses without the owner-gate flag (R5.24).

**Post-apply awareness:** the script detects an already-amended tool (`M2READ`, `MR2_IMAGE_WORDS`, `--memread-c`), rebuilds the pre-amendment baseline by reverse-applying the nine hunks, asserts `apply(baseline) == the tool`, and verifies the tool **at its real path** (R5.30). `--tool PATH` exercises that path against a staged copy without editing the repository's tool. The current (doubly-amended) state runs **126/126**, including R5.30 and the T-258 compatibility pin T1–T3 (§8.4); the pre-apply state adds no R5.30 line.

**One CLI wart, stated:** `--check-image --memread-c` still goes through the `--src`/`--len` validation, so it must be given the round's arguments (e.g. `--src 0x3f000b34 --len 0x160`). This is deliberate — the validation hunk is shared — and it is recorded here so the runbook line is exact.

### 6.2 The nine hunks (apply verbatim; `--print-patch` regenerates this)

```diff
T-261 tool amendment for tools/h12/sidc-payload.py (9 hunks)
'-' lines are the exact anchor text (each occurs exactly once);
'+' lines replace it.  No hunk changes any existing output except
by the constants it adds (verified: the seven sealed hashes hold).

--- hunk 1 ---
-def use_memread_layout_b() -> None:
-    """T-255 layout B: install the same image outside both name buffers."""
-    global MR_A_OFF, MR_A_VA
-    MR_A_OFF, MR_A_VA = MR_B_A_OFF, MR_B_A_VA
+def use_memread_layout_b() -> None:
+    """T-255 layout B: install the same image outside both name buffers."""
+    global MR_A_OFF, MR_A_VA
+    MR_A_OFF, MR_A_VA = MR_B_A_OFF, MR_B_A_VA
+
+# --- T-261 mode-2 bounded-read variant (SELECTABLE, NOT the default) ---------
+# (the block is emitted by --print-patch: M2READ = False, MR2_SRC = 0x3f000b34,
+#  MR2_LEN = 0x160, MR2_MAXLEN = 0x160, MR2_PAGE = 0x3f000000,
+#  MR2_PAGE_LEN = 0x10000, MR2_L2_VA = 0x3f006400, MR2_DESC = 0x3f005415,
+#  MR2_IMAGE_WORDS = [the 106 words above], MR2_IMAGE_LEN = 424,
+#  MR2_IMAGE_SHA256 = "f394cb07…3f03", and use_m2_image() which sets
+#  M2READ = True, the image, MR_MAX_ENTRIES = 0 and MR_POOL_WORDS = 10)

--- hunk 2 ---  (the image check gains an M2READ block: length, capacity, page, L2 VA)
--- hunk 3 ---  (the tail-literal structural check is gated on `L1READ or M2READ`)
--- hunk 4 ---  (the literal-target bound becomes `MR_IMAGE_LEN - 4 * MR_POOL_WORDS`)
--- hunk 5 ---  (plan_memread accepts mode 2 when M2READ; prints the mode-2 header)
--- hunk 6 ---  (the sweep gains RES_DESC / count>=1 for mode 2)
--- hunk 7 ---  (`--memread-c` CLI flag)
--- hunk 8 ---  (`--memread-c` implies `--memread-b`; installs the mode-2 image)
--- hunk 9 ---  (mode-2 request selection + the page-model refusal)
```

The full text of all nine hunks is exactly what `python3 -I scripts/disassembly/t261_bounded_read_payload.py --print-patch` prints (156 lines); it is generated from this script, not transcribed, so the lead can apply it with `--print-patch > /tmp/t261.patch` and a patch tool, or by hand in the order given. The measured images' constants are the ones in §2.2 and §6.1.

---

## 7. R6 — the contract wording for the Stage-3 owner proposal (W6-style)

### 7.1 What the round is

One owner-approved round, one command: `--plan --memread-c --src 0x3f000b34 --len 0x160` → `--run --memread-c --src 0x3f000b34 --len 0x160 --i-understand-this-is-owner-gated` (plan hash `160502a2…963c`). One merged pop under `0x40002740` and one payload pop under `0x40E4EF10`. The payload checks `TTBR0`/`TTBCR`, reads `L2[0]` at VA `0x3F006400`, requires `0x3F005415`, then copies **88 words** from `[0x3F000B34, 0x3F000C94)` into the unchanged output `[0x40E4EB00, 0x40E4ECA0)` and records `RES_SUM` over exactly those words plus `RES_DESC`.

### 7.2 The expected values (a mismatch is a **finding**, not a silent pass)

| Field | Expected | Consistent alternatives | A word outside these is a finding |
|---|---|---|---|
| `RES_DESC` | `0x3F005415` (the builder's large-page word, all 16 entries) | a word with type `01`, base `0x3F000000`, AP[1:0]≠00 and different S/TEX/C/B/AP[2]/XN bits — **the payload accepts those**; record it | a fault (`0`), another base, a non-large-page type, AP[1:0]=00 → `0xE3`, no target read |
| `RES_COUNT` | `88` | — | any other value |
| `RES_STATE` | `1` | `0xE0`/`0xE1`/`0xE2`/`0xE3` are the declared refusals (see below) | any other code |
| `RES_SUM` | the host's own sum over the 88 captured words | — | a mismatch |
| `counter` | `0x5A5A0003` (seed+3 — the remount pattern of F85–F88) | seed+n for the same n as the round's own pops | any other value |
| `DATA[0..88)` | **UNKNOWN — this is the first look.** See §7.4 | — | — |

### 7.3 The outcome text

**PASS** — "One round, one payload pop. `counter = 0x5A5A0003` (seed+3, the remount pattern), `RES_STATE = 1`, `RES_MAGIC = "READ"`, `RES_COUNT = 88`, `RES_SUM` equals the host's own sum over the 88 captured words, `RES_ARG0/RES_ARG1` echo `0x3F000B34`/`0x160`, and `RES_DESC` is the required 64-KB large page at `0x3F000000` with PL1 access (normally exactly `0x3F005415`). The 88 words at `[0x3F000B34,0x3F000C94)` are the first content evidence from the page; the capture is byte-identical after the reseat, the code first/last blocks are unchanged at every check, the hook family is restored and verified before every reseat, and `EXIT=0`."

**INCONCLUSIVE** — "The counter did not move (no freed node; the hook never ran), or it moved but `RES_STATE` stayed `0` (the payload ran on a non-first invocation), or the round returned `0xE1`/`0xE2` (the request, the page model or the measured gate differs from the design — the pre-state and the code blocks were verified before the pop). Re-plan the round and do **not** retry blindly; a `0xE2` means the live `TTBR0`/`TTBCR` is not the twice-measured value and Stage 3 must be re-derived from a fresh Stage-1 read."

**FAIL** — "Hang or reboot before the capture. Power-cycle; the state is volatile. Record the phase from the log (pre-pop / post-pop) and whether the reboot followed the payload pop. **The pre-declared abort risk (§3.6) is the expected cause if the reboot follows the pre-check `ldr`**: the runtime `L2` at `0x3F006400` is not the builder's table, or that VA is not mapped. No persistent damage is expected; the storage is untouched and the hook slot is RAM."

**ANOMALY** — "The counter moved and the result disagrees with the request: `RES_COUNT` ≠ 88, `RES_SUM` ≠ the host sum, an echo mismatch, the magic missing, `RES_STATE` = `0xE3` (the descriptor check refused the read — **`RES_DESC` then names the word that was found**, and the target was *not* read), the capture changed after the reseat, or a code first/last block changed at the merged pop. Stop, capture the numbers, do not run another pop."

**Descriptor-shape and mapping-premise clause (must travel with every outcome):** "The captured `RES_DESC` is the evidence, not a confirmation of the template. A `0xE3` is **not** an abort and **not** a delivery failure: it is the payload telling us that the mapping premise differs from the slice's builder, with `RES_DESC` naming the actual word. Report it as a finding: a different base means the table is not the one the builder installs; a fault means the target's page is unmapped and Stage 3 cannot proceed as designed; AP[1:0]=00 means no PL1 access. None of these is a silent pass."

**Acceptance gate for the rest of Stage 3:** only if `RES_STATE = 1` **and** `RES_DESC` decodes as a 64-KB large page at `0x3F000000` with PL1 access. Otherwise the page-read program is re-derived from the captured word.

### 7.4 The content expectation, stated honestly

**The bytes at VA `0x3F000B34` are NOT in the slice.** The slice is the APP at `0x40000000 + offset`; the target is boot-time/placed RAM content. The read is the first look at them, so no byte of the 88 words is predicted here, and **the contract's PASS is about the delivery mechanics (the sweep), not about the content**: the content decode is the payoff analysis.

What *is* known, and what would make the capture a finding either way:

* `0x3F000B34` lies **0x4C0 bytes beyond the end** of the 0x674-byte region the APP copies to `0x3F000000` (`0x400005F0–0x4000061C`: `ldr r1,=0x3F000000`, `ldr r2,=0x3F000674`, `ldr lr,=0x40E37C00`, `mov r3,#0`, the copy loop `ldr r0,[lr,r3]` / `str r0,[r3,r1]` at `0x40000604/08`, then `blx r3` at `0x4000063C` with `r0=0x3F000000` from `0x40000618`, `r1 = 0x674`, `r3 = 0xB34` from the literal at `0x400007D4`). `0xB34 − 0x674 = 0x4C0`. So the target is **not** a copy of slice bytes; it is whatever the boot placed in the rest of the page.
* Consequence for interpretation: a later round at `0x3F000000` can test the copy hypothesis directly (the 0x674 bytes should equal slice `[0x40E37C00, 0x40E38274)` if the APP's copy ran and nothing overwrote it) — that is the natural second round, and it does not need a new image.
* If the 88 words decode as A32 with coherent control flow, that supports the "loader-placed service at `0x3F000000`, entered at offset `0xB34`" hypothesis (PROVISIONAL, and *not* load-bearing for R2). If they are zero or uniform, the region is unwritten scratch and the F64 entry is elsewhere. Both outcomes are informative; neither is predicted.

---

## 8. Corrections and residuals

### 8.1 A correction to the T-258 §3.1 wording (no grade moves)

T-258 §3.1 and T-249 §5.4 wrote that the builder stores `0x3F005415` into "`PA 0x3F006400..0x3F00643C`" — correct — but the store is `str r1,[r2]` with `imm12 = 0` and `r2 = 0x3F000000 + r3_prev + 0x6400` (`0x400010FC = 0xE5821000`), **not** a register-offset `str r1,[r2,r3]`. The loop head is `0x400010EC` (`0x1AFFFFF9` at `0x40001100` targets `0x40001100 + 8 − 0x1C`), so entry 0 **is** written before `r3` is incremented. The conclusion (all 16 entries, entry 0 included) is unchanged; only the instruction-level description needed to be explicit, and this report's R2.2/R2.3 state it. A decoder that reads a register offset where `imm12 = 0` would compute the stores 4 bytes too high and (wrongly) report entry 0 as unwritten — this is the trap this note closes.

### 8.2 The L2 large-page shareability bit

T-258 §3.2's table lists "S=1" for `0x3F005415`. There is **no S bit in an L2 descriptor**: bits[31:16] are the base address (`0x3F00`), and with `TRE=0` the `1BB` row makes **TEX[0]** the shareable bit (T-226), which is 1 here. The decode in this script prints `S(TEX[0]) = 1` and does not use bit 16. Read permission, XN and memory type are unaffected.

### 8.3 Residual uncertainty

1. **The runtime `L2[0]` word** — the pre-check is the test (§3.7.1).
2. **The pre-check's own VA (`0x3F006400`, L2 index 6)** is supported by the same-loop argument, not measured (§3.7.2).
3. **The `0x3F000B34` content** — UNKNOWN until the round (§7.4).
4. **`RES_DESC`'s diagnostic value depends on the descriptor store landing**: the store is a plain `str` to `OUT+0x3C`, inside the unchanged output region and outside the FS writer targets (P6), but a `0xE3` that follows a *write* fault would be invisible; no such fault path exists (the write target is the payload's own RAM window).
5. **The tool's stale `--len` help text** ("max 0x540") and the tool's "the 40 code blocks" verify-line literal are known cosmetics from T-249/T-257; the amendment does not touch them (minimal diff), and the mode-2 bound is enforced in code with its own message.

### 8.4 The T-258 suite's layered-state correction (follow-up, 2026-12-01)

**The failure.** With the T-261 amendment applied on top of T-258's, `t258_l1_read_payload.py --check` ended in a traceback instead of its rev-2 promise of a clean check:

```
File "scripts/disassembly/t258_l1_read_payload.py", line 1801, in main
    hunks, baseline_src, patched_src, new_hash, applied = prep
ValueError: not enough values to unpack (expected 5, got 3)
```

**Root cause.** The T-258 script's applied-state model verifies the singly-amended tool by *reconstructing* the pre-T-258 source (reverse-applying its ten hunks) and asserting `apply(baseline) == tool`. T-261's hunks insert into the same regions — the module-constant block, the image check, the literal-target bound, the plan header, the argparse block, the memread dispatch — so three of those ten `new` texts no longer occur verbatim (today only hunks 3, 6 and 10 survive), `reverse_hunks` raised, and the error path returned a 3-tuple to a caller that unpacks five.

**The fix** (`scripts/disassembly/t258_l1_read_payload.py`, the only file changed outside this task's own paths):

* a **layered-state detector** (`LATER_LAYERS` / `later_amendments` / `state_name`) recognises a known later amendment (`T-261`: `M2READ`, `MR2_IMAGE_WORDS`, `--memread-c`) and prints a clean state line — `` R5 - STATE: AMENDED + T-261 (layered; pinned behaviours)``;
* in that state the script **stops trying to reconstruct any source** and verifies the T-258 pinned behaviours directly on the tool at its real path (R5.1/R5.30–R5.34): the six sealed hashes `649ba660 / b7cea08b / 48ed1b55 / 57cd29a0 / a375d2e7 / ab236587`, the **`--plan --memread-l1` pin `a90068b0…3decab`**, the three check-image invariants `b577f0d5…` / `61d3bafe…` / `066f4ae6…`, the owner-gate refusal, and the unchanged 416-B mode-1 image constants;
* the source-level check becomes a *record* of which hunk texts survive (`3,6,10`, 3/10 today) with a floor (a state where none survives is a rewrite, not a layer);
* the error path now returns a clean failure (`None` plus a message naming an undetectable state) instead of a short tuple, so **no traceback path remains**;
* the pre-apply and singly-amended paths are untouched in semantics: `--tool` on a staged reverse-applied copy gives **103/103** (pre-apply) and **104/104** (singly amended, the rev-2 numbers), and the layered state gives **102/102**.

**Pinned going forward** by T1–T3 in this task's script: the T-258 suite must exit 0 against the doubly-amended tool, print the layered state line, and print the four absolute pins.

### 8.5 Scope note: `tests/t250-memory-read-validation.py` is stale, not a T-261 regression

Running the older suites turned up one failure outside the T-258/T-261 surface: `t250` fails `A2.0/A2.1` (its hardcoded 146-word T-249 image and `IMG_SHA a6808ef2…`) and raises on `words[139]`. **It fails identically against the pre-T-261 tool** (`git show cce649c:tools/h12/sidc-payload.py`, demonstrated by pointing the test's tool load at that copy: A2.0, A2.1, A3.1, A3.2 fail and A3.3 raises `IndexError`). The suite is pinned to the superseded 584-B T-249 image, which T-252/T-255 replaced with the 93-word mode-0 image; it is **not** affected by this amendment and was not touched here. If the lead's battery still lists it, it needs its own re-baseline task.

---

## 9. Reproduction

```sh
python3 -I scripts/disassembly/t261_bounded_read_payload.py              # 126 checks, full report
python3 -I scripts/disassembly/t261_bounded_read_payload.py --check      # failures + summary
python3 -I scripts/disassembly/t261_bounded_read_payload.py --no-clang   # if clang is unavailable
python3 -I scripts/disassembly/t261_bounded_read_payload.py --print-words
python3 -I scripts/disassembly/t261_bounded_read_payload.py --print-patch
python3 -I scripts/disassembly/t261_bounded_read_payload.py --tool <copy>  # post-apply state, staged copy
```

The script fails closed on the slice SHA-256/size and the index SHA-256; it rebuilds the image, re-derives the placement and the F88 chain from the bytes, applies the amendment **in memory** (and to temp copies of both the baseline and the patched source for the CLI battery, including the four check-image paths), runs the stub round with the real image words, and reads the committed F88 capture and runbook read-only. It writes nothing outside a temp directory and never opens the tool for writing. Two runs are byte-identical.

**Hashes:** image `f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8` (424 B, 106 words); new plan `160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c`; script `c1ec7c194a5cb5b6155f3ab55768e4777740b290bb59d8fce66b23861918fa62` (two consecutive runs byte-identical).

---

## 10. Single best next experiment

**Apply §6 (nine hunks), re-pin `--plan --memread-c --src 0x3f000b34 --len 0x160` to `160502a2…963c`, and propose the round as the next owner-approved Stage-3 step.** One round, one merged pop, one payload pop: it returns 88 words of the page at the F72-re-pointed entry, the governing `L2[0]` word (`RES_DESC`), and a self-verifying count/sum — with the abort risk narrowed to the single pre-check read (§3.6) and all four outcome texts fixed in advance (§7.3). The *second* round is already served by the same image: `--src 0x3f000000 --len 0x160` (the blob) and `--src 0x3f006400 --len 0x4` (the table word) turn the delivery into content. Do not combine the first round with any other payload or host file operation.

---

## 11. Proposed canonical changes (lead-only; nothing here is promoted)

1. **XHF-448 evidence link:** this report at its commit, plus the two hashes — image `f394cb07…3f03` (424 B) and new plan `160502a2…963c`; grade R1–R6 as in §1 (R2's runtime half CONDITIONAL until the round).
2. **The Stage-3 proposal package:** the tool amendment (§6.1, nine hunks, applied by the lead), the plan hash re-pinned, and the §7.3 contract text with §3.6's abort clause. The round stays behind the owner approval gate.
3. **A correction record for §8.1** (the builder's store form and loop head; entry 0 *is* written) and **§8.2** (no S bit at L2; shareability is TEX[0] under `TRE=0`) — both documentation-level, no grade moves.
4. **A note for the Stage-3 program:** one mode-2 image serves the whole 64-KB page; the first round is the entry at `0x3F000B34`, and the blob round at `0x3F000000` is the direct test of the `0x674`-byte copy hypothesis (§7.4).
