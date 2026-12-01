# T-258 — the mode-1 L1-read payload (Phase A static design)

**Task:** T-258 (Linear `XHF-443`). **Status:** static, read-only, offline; **no live round is authorised by this task**. Nothing here is a promotion; the lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t258_l1_read_payload.py` → **103/103 checks PASS** in the pre-apply state and **104/104** in the post-apply state (`--tool <applied copy>`); exit 0 (exit 1 = a self-check failed; exit 2 = slice/index/dependency). Script SHA-256 `2249b36dbff3116ef8c317bbe5d0fd6ca0cb8bc98e747b06ff2acaeabd831718`; two consecutive runs are byte-identical. **Revision 2 (2026-12-01):** the R5 amendment is corrected after the lead's suite battery caught a mode-0 regression in the rev-1 spec — see §6.0. The image, the plan hash and R1–R4/R6 are unchanged.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified every run); index SHA-256 `323f6ed0…22a5` (verified; no index query is used — every claim below is raw-byte level). `VA = 0x40000000 + file offset` (**PROVISIONAL**, inherited).
**Image (this task):** 104 words / **416 B**, entry **`0x40E4EF10`** (window offset `0x100E`, layout B), SHA-256 **`d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049`**, hand encoder == clang byte for byte. The new tool plan hash is **`a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab`** (`--plan --memread-l1`).
**Inputs:** the T-258 brief; T-249 and `scripts/disassembly/t249_memory_read.py` (the 584-B three-mode design, its encoder and its interpreter); T-252/T-255/T-256 (the placement arc and its validation); T-257/F87 (the live-proven layout-B span and margins); `tools/h12/sidc-payload.py` at HEAD (unmodified, SHA-256 `00690bec…`); T-218 (the window XN/attribute map) and F69; T-226 (TRE=0 semantics); F86/F87 (TTBR0 `0x3F00404A`, TTBCR `0x21`, SCTLR `0x20C5187D`, 14/15 registers byte-identical across two boots).
**Bounds kept:** no device/USB/camera operation; no extraction; no edit to `tools/h12/sidc-payload.py` (the amendment is **specified only**); no write to `firmware/original/`; no Linear/Notion write; no legacy repository access; no write below window offset `0x400`.

---

## 0. Answer in one paragraph

A one-round mode-1 image exists and fits: **416 B inside the live-proven 432-B layout-B span**, entering at `0x40E4EF10`, ending `0x40E4F0B0` (window offset `0x11AE`), **16 B of span margin**, `0x38 B` below object 1's `+0x400` block and `0x18 B` above its short-name field. It keeps the proven T-249 skeleton (counter guard, saved `r0/r1`, request parse, result block, `ldr pc` tail) and swaps the 15-read CP15 dump for a **two-read MMU gate plus a 50-word L1 read**: `TTBR0 & 0xFFFFE000 == 0x3F004000` and `TTBCR == 0x21` are checked **before any memory access**, then a 10-word immutable span table inside the image drives a generic copy loop over the four target spans (16 + 1 + 32 + 1 = **50 words**, with L1[0x40E] read twice as a free internal consistency check). The request carries only **mode 1, `arg0 = 0x3F004000`, `arg1 = 50`** and the checksum — **no host-supplied read address**, so the payload cannot be pointed anywhere; a tampered request is refused with a state code before the first `ldr`. The read path to `VA 0x3F004000` is statically supported: the reachable reset-path builder installs `L1[0x3F0] = 0x3F006401` → `L2[0] = 0x3F005415`, a 64 KB **large page** mapping `0x3F000000..0x3F00FFFF` to `PA 0x3F000000..0x3F00FFFF` with **AP[1:0]=01 (access flag set, PL1 RW), XN=0, domain 0, TEX=101/C=0/B=1 → Normal WB-WA Inner+Outer, Inner Shareable** (T-226, TRE=0); the alternative Boot-ROM shape, the identity **section** `0x3F015406`, gives the same rights. The residual risk is stated in §3.5: if the runtime `L1[0x3F0]` did **not** map its own VA, the **first** `ldr` data-aborts in the callback context → an unclean reboot, no persistent damage. The tool amendment is ten anchored hunks (specified, not applied); under them **all six sealed hashes are byte-identical** and the new plan hash is `a90068b0…3decab`, verified by running the patched source as a real CLI.

---

## 1. Grades

| Req | Check | Grade | One line |
|---|---|---|---|
| **R1** | The image | **PASS** | 104 words / 416 B at `0x40E4EF10`, end `0x40E4F0B0` (off `0x11AE`); span 432 B → 16 B margin; 0x38 B to the `+0x400` block; skeleton kept; CP15 core swapped; **only mode 1** accepted; hand == clang byte for byte; two simulated mutations change behaviour. |
| **R2** | The read path | **PASS** (static) / **CONDITIONAL** (runtime table) | The reachable builder's chain re-derived from the slice: `L1[0x3F0]=0x3F006401` → `L2[0]=0x3F005415` → VA `0x3F004000` is a mapped, PL1-readable, XN=0 large page, Normal WB-WA Inner+Outer, Inner Shareable; AF set (AP[0]=1) with SCTLR.AFE=1/HA=0 → no access-flag fault and **no descriptor write on the read**. The abort risk is pre-declared (§3.5). |
| **R3** | The request packing | **PASS** | `(start,count)` cannot express four spans in one round; the 16-word header has 1 unallocated word, so a 4-span list cannot go there; the spans are **image constants** and the request carries the declared `(arg0, arg1)` intent that the payload checks. One round, 50 words. |
| **R4** | The self-verification contract | **PASS** (model) | Counter `seed+n` (n=3 on the remount pattern), `RES_STATE=1`, `RES_COUNT=50`, `RES_SUM` over the captured words, the echoes, `RES_MAGIC`, the duplicated `L1[0x40E]` word; refusals 0xE0/0xE1/0xE2 are exercised in the interpreter. |
| **R5** | The tool amendment (specified) | **PASS** (rev 2) | Ten anchored hunks; the six sealed hashes byte-identical; **all three check-image paths pass, and the mode-0 and layout-B ones are byte-identical to the unamended tool** (the rev-1 defect and its correction are in §6.0); new plan hash unchanged `a90068b0…3decab`; stub rc 0 / rc 0 / mutation rc 115; the script verifies the pre-apply **and** the post-apply state. |
| **R6** | The contract wording | **PASS** (text in §7) | PASS / INCONCLUSIVE / FAIL / ANOMALY text with the descriptor-shape expectations and the R2 abort clause, ready for the Stage-2 owner proposal. |

Corrections are recorded in §6.0 (the rev-1 amendment defect) and §8 (one to a T-249 reading, §8.1; one to a T-249 helper decoder, §8.2; one on the section-attributes template, §8.3); none changes a T-249 grade.

---

## 2. R1 — the image

### 2.1 Layout and the exact end

| Item | Value |
|---|---|
| Entry `A` | `0x40E4EF10` (layout B, object 1 + `0x228`; window offset `0x100E`, `0x100E mod 4 = 2`) |
| Image | **104 words = 416 B = `0x1A0`**, `[0x40E4EF10, 0x40E4F0B0)` |
| End | VA `0x40E4F0B0`, window offset **`0x11AE`** |
| Span | `[0x40E4EF10, 0x40E4F0C0)` = **432 B = 27 × 16-B blocks**, end offset `0x11BE` |
| Span margin | **16 B** (one block; the tool zero-pads 4 words) |
| Upper object boundary | object 1's `+0x400` block at `0x40E4F0E8` → **0x38 B** clear of the image end |
| Lower boundary | object 1's short-name field ends `0x40E4EEF8` → the span starts **0x18 B** above it |
| Output | unchanged: `[0x40E4EB00, 0x40E4ECA0)` (26 blocks, data at `+0x40`, 352 B capacity for 200 B of capture) |
| Table / pool | span table at `0x40E4F068` (10 words), literal pool at `0x40E4F090` (8 words, the last 0x20 B) |

Instruction map (word index → VA): `entry` 0 → `0x40E4EF10`; request parse 9 → `0x40E4EF34`; MMU gate 27 → `0x40E4EF7C`; read setup 36 → `0x40E4EFA0`; `outer` 38 → `0x40E4EFA8`; `inner` 43 → `0x40E4EFBC`; `done` 48 → `0x40E4EFD0`; `finish` 59 → `0x40E4EFFC`; `sum_loop` 63 → `0x40E4F00C`; `sum_done` 68 → `0x40E4F020`; `bad` 74 → `0x40E4F038`; `badargs` 76 → `0x40E4F040`; `badtab` 78 → `0x40E4F048`; `store` 79 → `0x40E4F04C`; `tail` 81 → `0x40E4F054`; span table 86 → `0x40E4F068`; pool 96 → `0x40E4F090`.

### 2.2 The skeleton that was kept

The first nine words are the T-249 entry, unchanged in shape: `ldr r12,=OUT`; `str r0,[r12,#0x18]`; `str r1,[r12,#0x1C]`; `ldr r3,[r12,#0x20]`; `add r3,#1`; `str r3,[r12,#0x20]`; `ldr r2,=0x5A5A0001`; `cmp r3,r2`; `bne tail`. The request block, the result block and the `tail` (`ldr r0,[r12,#0x18]`; `ldr r1,[r12,#0x1C]`; `ldr pc,[pc,#0]`; `nop`; `.word 0x4005B90C`) keep the T-249 offsets, so the tool's pre-state builder and sweep need no new header layout. Only `r0-r3` and `r12` are written; there is **no stack instruction** and **no write to `r4-r11`/`sp`/`lr`** (checked by Capstone on the instruction stream). The image contains exactly one absolute pointer to itself (`RANGES = 0x40E4F068`); the tool pins `A`, and the hash covers the table.

### 2.3 The CP15 core → the L1-read core

The 15-read dump is replaced by two CP15 reads and one memory loop:

```
mrc p15,0,r2,c2,c0,0    ; TTBR0      EE122F10
ldr r3,=0xFFFFE000      ; and-mask   (the base is bits[31:13] for N=1)
and r2,r2,r3            ;            E0022003
ldr r3,=0x3F004000      ; the measured base
cmp r2,r3 ; bne badtab  ;            E1520003
mrc p15,0,r2,c2,c0,2    ; TTBCR      EE122F50
cmp r2,#0x21 ; bne badtab
```

then, with `r12` reused as the record cursor and the destination cursor in `r0`:

```
add r0,r12,#0x40 ; ldr r12,=0x40E4F068
outer: ldr r1,[r12],#4      ; va
       ldr r2,[r12],#4      ; count (0 terminates)
       cmp r2,#0 ; beq done
       add r2,r1,r2,lsl #2  ; end
inner: ldr r3,[r1],#4       ; the plain ldr that reads L1
       str r3,[r0],#4
       cmp r1,r2 ; blo inner
       b outer
```

`r0` then yields `RES_COUNT = (r0 - OUT - 0x40)/4`, compared with `arg1`; a mismatch writes `RES_STATE = 0xE1` and **does not publish** the result block. The checksum pass over `DATA[0..count)` and the `READ`/`1` stores follow the T-249 `finish` block.

### 2.4 The image words (little-endian, word 0 = `0x40E4EF10`)

```
0xE59FC178 0xE58C0018 0xE58C101C 0xE59C3020 0xE2833001 0xE58C3020
0xE59F2164 0xE1530002 0x1A000047 0xE59C3000 0xE59F2158 0xE1530002
0x1A00003C 0xE59C0004 0xE3500001 0x1A000039 0xE59C1008 0xE59C200C
0xE59C3010 0xE0833002 0xE0833001 0xE0833000 0xE59F212C 0xE0833002
0xE59C2014 0xE1530002 0x1A00002E 0xEE122F10 0xE59F3118 0xE0022003
0xE59F3114 0xE1520003 0x1A00002C 0xEE122F50 0xE3520021 0x1A000029
0xE28C0040 0xE59FC0FC 0xE49C1004 0xE49C2004 0xE3520000 0x0A000005
0xE0812102 0xE4913004 0xE4803004 0xE1510002 0x3AFFFFFB 0xEAFFFFF5
0xE59FC0B8 0xE040000C 0xE2400040 0xE1A00120 0xE58C0028 0xE59C200C
0xE1500002 0x1A000013 0xE59C1008 0xE58C1034 0xE58C2038 0xE28C0040
0xE59C2028 0xE3A01000 0xE0802102 0xE1500002 0x2A000002 0xE4903004
0xE0811003 0xEAFFFFFA 0xE58C102C 0xE59F2080 0xE58C2030 0xE3A02001
0xE58C2024 0xEA000006 0xE3A020E0 0xEA000002 0xE3A020E1 0xEA000000
0xE3A020E2 0xE58C2024 0xEAFFFFFF 0xE59C0018 0xE59C101C 0xE59FF000
0xE320F000 0x4005B90C 0x3F004000 0x00000010 0x3F004FC0 0x00000001
0x3F005000 0x00000020 0x3F005038 0x00000001 0x00000000 0x00000000
0x40E4EB00 0x5A5A0001 0x52455100 0x5A5A5A5A 0xFFFFE000 0x3F004000
0x40E4F068 0x52454144
```

Words 86–95 are the span table `(0x3F004000,16) (0x3F004FC0,1) (0x3F005000,32) (0x3F005038,1) (0,0)`; words 96–103 are the pool `OUT, SEED+1, "REQ\0", SALT, MASK, TTB, RANGES, "READ"`.

### 2.5 Two independent encoders, and the mutations

The hand encoder (the T-249 `enc_*`/`assemble` functions, with `and_reg` added by delegating to `enc_dp_reg("and",…)`) and clang (`-target armv7-none-eabi`) produce **byte-identical** 416 B (`clang sha d5e0e2a6…`). The clang source references the pool by **label** (`ldr r12, lit_out`), so clang computes every PC-relative displacement itself; the hand path is additionally verified by recomputing each site's target from the encoded stream (R1.15) and each branch target from Capstone (R1.16).

Two mutations are **simulated with the real interpreter**, not merely word-pinned:
* replace `bne tail` with a no-op and pass a second invocation (`counter = seed+5`): the mutated image **re-captures** (`RES_STATE=1`, `RES_COUNT=50`) — the guard is load-bearing;
* widen `cmp r0,#1` to `cmp r0,#2` and pass a mode-2 request: the mutated image **accepts it** (`RES_STATE=1`), while the unmutated image refuses with `0xE0`.

The remaining pins (`cmp r2,r3` for TTBR0, `cmp` of `RES_COUNT` vs `arg1`, the A32 tail literal occurring once) are word-level checks; they are labelled as such.

---

## 3. R2 — the read path: is VA `0x3F004000` mapped, readable, non-XN?

### 3.1 What the slice says the table looks like

Re-derived from the hash-pinned slice (script R2.1–R2.4; all words are absolute source bytes):

* `0x400010A0 mov r3,#0; 0x400010A4 movw r1,#0x5615` — the L2 fill loop stores `r1` to `PA 0x3F006000 + k*4` for k=0..15.
* `0x400010CC..D4` zero `PA 0x3F006040..0x3F0063FC` (that L2's entries 16..255).
* `0x400010D8 ldr r3,=0x3F004000; 0x400010DC ldr r2,=0x3F006001; 0x400010E4 str r2,[r3]` → **`L1[0] = 0x3F006001`** (page table at PA `0x3F006000`).
* `0x400010E8..FC` (the `r1 = pool 0x4000113C = 0x3F005415` loop) store `PA 0x3F006400..0x3F00643C`.
* `0x4000111C ldr r2,=0x3F006401; 0x40001120 ldr r3,=0x3F004000; 0x40001124 str r2,[r3,#0xfc0]` → **`L1[0x3F0] = 0x3F006401`** (page table at PA `0x3F006400`).
* `0x40001108..118` zero `PA 0x3F006440..0x3F0067FC`.

So under the reachable builder the translation for **VA `0x3F004000`** is: L1 index `0x3F0` → page table `0x3F006400` → L2 index 0 → **`0x3F005415`** → PA `0x3F000000 + 0x4000 = 0x3F004000`. The table's own 4 KB is therefore reachable at exactly the VA the payload reads.

### 3.2 The descriptor decode (script R2.8–R2.11)

| Shape | Word | Type | Base | AP | XN | Domain | TEX/C/B | Memory type (TRE=0, T-226) |
|---|---|---|---|---|---|---|---|---|
| reachable builder, L2 large page | `0x3F005415` | large page `01` | `0x3F000000` | `AP[1:0]=01`, AP[2]=0 | bit15 = **0** | n/a at L2 (domain = L1's 0) | `101/0/1`, S=1 | **Normal, Outer WB-WA, Inner WB-WA, Inner Shareable** |
| Boot-ROM/UPD-style section | `0x3F015406` | section `10` | `0x3F0` (identity) | `AP[2:0]=001` | bit4 = **0** | 0 | `101/0/1`, S=1 | same |

Both give an identity mapping of `0x3F000000..0x3F00FFFF`, **PL1 read/write**, **not execute-never**. With `SCTLR.TRE = 0` (measured `0x20C5187D` in both live rounds) the descriptor bits are authoritative and `TEX=101` is the Normal `1BB` row (DDI0406C Table B3-10; T-226 T226-1/T226-2), not the PRRR/NMRR path that T-218 §4 assumed.

### 3.3 Two additional facts that make the read clean

* **`TTBCR = 0x21` decodes to N=1, PD0=0, PD1=1** — TTBR0 walks are enabled, TTBR0 covers VA < `0x80000000` (both `0x3F004000` and the 0x40E section use it), TTBR1 is disabled (irrelevant: all VAs here are below `0x80000000`). The payload checks the whole word, so a changed PD0 is also refused.
* **`SCTLR.AFE = 1` (bit 29) and `HA = 0` (bit 17)**: in the short-descriptor format AP[0] is the access flag, and with HA=0 the hardware does **not** update it. Both candidate descriptors have AP[0]=1 (AF set), so the read takes **no access-flag fault and writes nothing back to the table**. The only memory effect of the read is an optional cache linefill in a Normal WB-WA region.

### 3.4 What would refute this statically

The runtime table is built before the APP (Boot-ROM), and the builder above runs only under its chip-rev gate. If the runtime `L1[0x3F0]` were neither `0x3F006401` nor a section with base `0x3F0`, the read target could be unmapped. The payload's own TTBR0/TTBCR gate does not cover this; the **read is the test**, and T-218's position that the table entry cannot be read from the held bytes still stands. This is why the round is a measurement, not a proof.

### 3.5 The abort risk, pre-declared (goes in the owner proposal verbatim)

> **If the runtime `L1[0x3F0]` does not map VA `0x3F004000`, the payload's first `ldr` data-aborts inside the VFS/FreeNode callback.** The abort is taken at PL1/System with `VBAR = 0x40000000` filled; in practice this is an **unclean reboot** of the camera. **No persistent damage is expected**: the payload writes only the RAM output window (`0x40E4EB00..0x40E4ECA0`), never touches the SD card or internal storage, and the `+0x890` hook slot and the output region are volatile RAM that a fresh boot re-initialises. The residual, unquantified risk is that the abort interrupts an unmount in flight, leaving the in-RAM FS state inconsistent for the remainder of that boot (the card's contents are not written by us; a remount after the reboot re-reads them). The tool restores the hook family and verifies it **before every reseat cue**, so an abort cannot leave a host pointer in the slot across a power cycle.

---

## 4. R3 — the request packing

**Options considered.**

1. **(start, count), one span per round** (the T-249 mode-1 semantics). `arg0`/`arg1` are one contiguous pair, so the four spans need **four payload pops** (four merged pops, four card-out/in owner operations) and four rounds of pre-state/read-back — four times the exposure for the same 50 words. Rejected.
2. **A range list in the request area `+0x14..+0x40` (11 words).** The proven header allocates every word in that range except `+0x3C` (`RES_FLAGS`, reserved and unused): `+0x14` CHECK, `+0x18/0x1C` SAVE_R0/R1, `+0x20` COUNTER, `+0x24..0x38` the result block. A 4-span list needs 8 words **plus** a terminator/count, so it does not fit; relocating the header to make room would invalidate the sealed tool pre-state and the F86/F87-verified read-back sweep for no operational gain. Additionally, host-supplied addresses would turn a fixed measurement into an arbitrary-read primitive. Rejected on both counts.
3. **A fixed span table inside the image** (chosen). The four spans are a property of the *measured* map (`TTBR0 = 0x3F00404A` twice), so they belong in the image, not the request. The request then carries a **declared intent** that the payload *checks*: `mode = 1` (only), `arg0 = 0x3F004000` (the expected table base), `arg1 = 50` (the expected word count), `arg2 = 0`, and the T-249 checksum. The read addresses cannot be influenced by the host; the only words the payload writes are the 50 capture words (bounded by the immutable table) plus its own header fields.

**The exact request block** (the host's P1 pre-state, `OUT = 0x40E4EB00`; everything else zero):

| OUT+ | Field | Value | Meaning |
|---|---|---|---|
| `0x00` | REQ_MAGIC | `0x52455100` | "REQ\0" |
| `0x04` | REQ_MODE | `0x00000001` | mode 1 only |
| `0x08` | ARG0 | `0x3F004000` | the expected TTBR0 base (checked against the register, not used as an address) |
| `0x0C` | ARG1 | `0x00000032` | the expected word count (checked against the capture) |
| `0x10` | ARG2 | `0x00000000` | — |
| `0x14` | REQ_CHECK | `0x995A9A8D` | `(mode + arg0 + arg1 + arg2 + 0x5A5A5A5A)` |
| `0x20` | COUNTER | `0x5A5A0000` | the seed; the payload increments it and acts only when it equals the seed |
| `0x40..0x108` | DATA | (zero) | 50 words of capture |
| `0x108..0x1A0` | — | (zero) | unused output capacity (152 B) |

The four spans, as image constants (`0x40E4F068`): `(0x3F004000,16)`, `(0x3F004FC0,1)`, `(0x3F005000,32)`, `(0x3F005038,1)`, `(0,0)` terminator — **50 words**, with `L1[0x40E]` read twice (`DATA[31]` inside the 32-word run, and `DATA[49]`); the two must agree.

**Why 50 and not 49.** The duplicate is deliberate: it costs one word of capacity and gives a free internal consistency check on the read path (same table, same invocation, two reads). The brief's four spans are covered exactly as listed.

---

## 5. R4 — the self-verification contract, mode 1

The script executes the **real image words** in the T-249 interpreter against a two-region fake memory (the 0x1027 window and a read-only table model) and checks:

| # | Expectation | Script result |
|---|---|---|
| R4.1 | n = 0 (counter ≠ seed): only the counter and the two saves move; **zero** table reads | PASS (`counter seed+6`, 0 reads) |
| R4.2 | n = 1: exactly the 50 words, in span order | PASS |
| R4.3 | every read inside the four spans; 16 / 1 / 33 / 2 (the 0x40E word counted in both spans) | PASS |
| R4.4 | `RES_COUNT = 50`; `RES_SUM` = the 32-bit sum over the captured words | PASS (model `0xDE1C18C8` — a **model** value, not a prediction) |
| R4.5 | `RES_MAGIC = "READ"`, `RES_STATE = 1`, echoes `0x3F004000` / 50, counter `seed+1` | PASS |
| R4.6 | the duplicated `L1[0x40E]` word agrees (`DATA[31] == DATA[49]`) | PASS |
| R4.7 | the captured `L1[0x40E]` decodes as a section with base `0x40E` (model) | PASS |
| R4.8 | the tail enters `0x4005B90C` with `r0/r1` restored | PASS |
| R4.9 | n = 2, 3: the counter advances by one, the result block is **not** rewritten | PASS |
| R4.10–14 | mode 0 → `0xE0`; moved TTBR0 → `0xE2`; changed TTBCR → `0xE2`; bad checksum → `0xE0`; `arg1` ≠ table total → `0xE1` (capture made, result not published) | PASS |
| R4.15 | (model) an absent table word raises on the first read — the pre-declared FAIL mode | PASS |

**What the live round must show** (declared before the round; none of it is inferred here): `counter = 0x5A5A0003` (n = 3, the remount pattern seen in F85/F86/F87), `RES_STATE = 1`, `RES_MAGIC = "READ"`, `RES_COUNT = 50`, `RES_SUM` = the host's own sum over the 50 captured words, `RES_ARG0 = 0x3F004000`, `RES_ARG1 = 50`, `DATA[31] == DATA[49]`, and the whole capture byte-identical across the post-reseat re-read.

---

## 6. R5 — the tool amendment (specified, **not applied**)

### 6.0 Correction record (revision 2 — after the lead's suite battery)

**Defect (rev 1, found by the lead, reproduced here).** The rev-1 amendment replaced the mode-0 tail-literal check
with `MR_TAIL_IDX = MR_IMAGE_LEN // 4 - 2` (word 91 for the 93-word T-249 image) and applied it unconditionally.
The T-249 image's TAIL literal is at **word 86** — its literal pool is *seven* words (`[86]=0x4005B90C`, `[87]=OUT`,
`[88]=SEED1`, `[89]=REQ`, `[90]=SALT`, `[91]=RESM`, `[92]=0`) — so word 91 is `0x52454144` and the check fired:
`--check-image --memread` and `--memread-b` printed the correct mode-0 facts (`93 words, 372 B`, sha `10ef7121…9542`)
and then **`FAIL: the tail literal drifted`, rc 1**; the lead's suite fallout was t255 Q5.21, t256 V9 (memread and
memread-b) and t253 W5.3. Reproduced from the rev-1 spec here: both paths rc 1, `--check-image --memread-l1` rc 0.
**The verification gap:** rev 1 exercised `_check_image_memread` only *after* `use_l1_image()`, so the mode-0 branch of
that function was never run under the patch, and the plan hashes do not cover the check-image paths.

**Correction.** The two image-layout checks are now state-gated:
* `MR_POOL_WORDS` (hunk 1) keeps its T-249 value **6** and becomes **8** only inside `use_l1_image()`; the branch scan
  bound is `len(MR_IMAGE_WORDS) - MR_POOL_WORDS`, which is the original `- 6` for every pre-existing image.
* the tail check (hunk 4) is `if L1READ: <structural: the word before TAIL is the nop, the word before that is
  ldr pc,[pc,#0]> else: <the original two-line expression, verbatim>`; `MR_TAIL_IDX` is gone.
No other hunk changed, and the image, the plan hash and the six sealed hashes are unaffected.

**Evidence, all from real CLIs over staged copies of both sources (script R5.22–R5.25):**

| Path | unamended tool | corrected patch |
|---|---|---|
| `--check-image --memread` | rc 0, 454 B, sha `b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7` | rc 0, **byte-identical** |
| `--check-image --memread-b` | rc 0, 454 B, sha `61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629` | rc 0, **byte-identical** |
| `--check-image --memread-l1` | (no such mode) | rc 0, `104 words, 416 B`, sha `d5e0e2a6…4104`, `memread image checks PASS` |
| the six sealed hashes | — | byte-identical (`649ba660 / b7cea08b / 48ed1b55 / 57cd29a0 / a375d2e7 / ab236587`) |
| `--plan --memread-l1` | — | `a90068b0…3decab` (unchanged) |

**Post-apply awareness.** The script detects an already-amended tool (`L1READ`, `MR1_IMAGE_WORDS` and `--memread-l1`
in the source), rebuilds the pre-amendment baseline by **reverse-applying** the ten hunks, asserts that
`apply(baseline) == the tool`, and verifies the tool **at its real path** (R5.25). `--tool PATH` exercises that path
against a staged copy without editing the repository's tool. Pre-apply 103/103, post-apply 104/104, both exit 0.

### 6.1 The amendment (specified, not applied)

`tools/h12/sidc-payload.py` is untouched (the script only reads it). The amendment is **ten anchored hunks**; `--print-patch` emits exactly this text. The script applies them to an in-memory copy of the source, execs it, and then also writes the **baseline and the patched** source to a temp directory and runs each as a **real CLI** (R5.18–R5.25).

**New opt-in mode:** `--memread-l1` (implies `--memread-b`, which implies `--memread`). The request is fixed: mode 1, `arg0 = MR1_ARG0 = 0x3F004000`, `arg1 = MR1_ARG1 = 50`. One module constant, `MR_POOL_WORDS`, tells `_check_image_memread` how many literal-pool words to skip in its branch/literal scan — **6** (the T-249 value) unless `use_l1_image()` sets it to **8**; the tail check is gated on `L1READ` (§6.0). For mode 0 every existing output is byte-identical, and the three check-image paths are verified byte-for-byte (R5.22–R5.24). The sweep gains one mode-1 check: `DATA[0x1F] == DATA[0x31]` (the duplicated `L1[0x40E]`).

**Hashes (verified, R5.1/R5.3/R5.18):**

| CLI | SHA-256 | Under the patch |
|---|---|---|
| `--plan` | `649ba660…1300` | byte-identical |
| `--plan --merged` | `b7cea08b…1cfbc3a` | byte-identical |
| `--plan --readout` | `48ed1b55…7074` | byte-identical |
| `--plan --memread` | `57cd29a0…69408` | byte-identical |
| `--check-image` | `a375d2e7…0157` | byte-identical |
| `--plan --memread-b` | `ab236587…d199` | byte-identical |
| **`--plan --memread-l1` (new)** | **`a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab`** | the mode's plan (380 lines; 27 code + 26 output writes) |

**Stub round** (the real `_round_body_memread`, a fake 0x1027 window, the **real image executed** at the payload pop): layout B + the observed writer (`"USBSTR.TXT\0"` at `0x40E4EAB8`) → **rc 0**; layout B + a 200-character long name at object 0 → **rc 0**; the payload pop produced `RES_COUNT = 50` and the model's `RES_SUM`; the **mutation** (the same round with the code at the superseded `0x40E4E900`, inside object 0's long-name buffer, plus the 200-character name) → **rc 115** (the post-merged-pop code check sees the smash); a span outside the table → the image check fails.

### 6.2 The hunks (apply verbatim; revision 2)

```diff
T-258 tool amendment for tools/h12/sidc-payload.py (10 hunks)
'-' lines are the exact anchor text (each occurs exactly once);
'+' lines replace it.  No hunk changes any existing output except
by the constants it adds (verified: the six sealed hashes hold).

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
+# --- T-258 mode-1 L1-read variant (SELECTABLE, NOT the default) --------------
+# One 416-byte A32 payload at the T-255 layout-B placement.  A host-written
+# request block selects mode 1 only: the payload checks TTBR0/TTBCR, then reads
+# the four runtime L1 spans (50 words) named by an immutable in-image table.
+# MR_POOL_WORDS lets _check_image_memread skip the whole literal pool (6 for the
+# T-249 image, 8 for this one).  Every other l1-specific check is gated on L1READ,
+# so the mode-0 outputs are byte-identical to the pre-amendment tool.
+L1READ = False
+MR_POOL_WORDS = 6                # the T-249 image: 6 pool words at the end
+MR1_ARG0 = 0x3f004000          # the expected TTBR0 base
+MR1_ARG1 = 50                 # the expected word count
+MR1_SPANS = ((0x3F004000, 16),
+             (0x3F004FC0, 1),
+             (0x3F005000, 32),
+             (0x3F005038, 1))
+MR1_IMAGE_WORDS = [
+    0xE59FC178, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
+    0xE59F2164, 0xE1530002, 0x1A000047, 0xE59C3000, 0xE59F2158, 0xE1530002,
+    0x1A00003C, 0xE59C0004, 0xE3500001, 0x1A000039, 0xE59C1008, 0xE59C200C,
+    0xE59C3010, 0xE0833002, 0xE0833001, 0xE0833000, 0xE59F212C, 0xE0833002,
+    0xE59C2014, 0xE1530002, 0x1A00002E, 0xEE122F10, 0xE59F3118, 0xE0022003,
+    0xE59F3114, 0xE1520003, 0x1A00002C, 0xEE122F50, 0xE3520021, 0x1A000029,
+    0xE28C0040, 0xE59FC0FC, 0xE49C1004, 0xE49C2004, 0xE3520000, 0x0A000005,
+    0xE0812102, 0xE4913004, 0xE4803004, 0xE1510002, 0x3AFFFFFB, 0xEAFFFFF5,
+    0xE59FC0B8, 0xE040000C, 0xE2400040, 0xE1A00120, 0xE58C0028, 0xE59C200C,
+    0xE1500002, 0x1A000013, 0xE59C1008, 0xE58C1034, 0xE58C2038, 0xE28C0040,
+    0xE59C2028, 0xE3A01000, 0xE0802102, 0xE1500002, 0x2A000002, 0xE4903004,
+    0xE0811003, 0xEAFFFFFA, 0xE58C102C, 0xE59F2080, 0xE58C2030, 0xE3A02001,
+    0xE58C2024, 0xEA000006, 0xE3A020E0, 0xEA000002, 0xE3A020E1, 0xEA000000,
+    0xE3A020E2, 0xE58C2024, 0xEAFFFFFF, 0xE59C0018, 0xE59C101C, 0xE59FF000,
+    0xE320F000, 0x4005B90C, 0x3F004000, 0x00000010, 0x3F004FC0, 0x00000001,
+    0x3F005000, 0x00000020, 0x3F005038, 0x00000001, 0x00000000, 0x00000000,
+    0x40E4EB00, 0x5A5A0001, 0x52455100, 0x5A5A5A5A, 0xFFFFE000, 0x3F004000,
+    0x40E4F068, 0x52454144,
+]
+MR1_IMAGE_LEN = 416
+MR1_IMAGE_SHA256 = "d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049"
+
+
+def use_l1_image() -> None:
+    """T-258: install the mode-1 L1-read image and its request constants."""
+    global L1READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
+    global MR_POOL_WORDS
+    L1READ = True
+    MR_IMAGE_WORDS = list(MR1_IMAGE_WORDS)
+    MR_IMAGE_LEN = MR1_IMAGE_LEN
+    MR_IMAGE_SHA256 = MR1_IMAGE_SHA256
+    MR_MAX_ENTRIES = MR1_ARG1
+    MR_POOL_WORDS = 8

--- hunk 2 ---
-    need(MR_MAX_ENTRIES * 4 <= MR_OUT_LEN - MR_DATA_OFF,
-         "the mode-1 entry cap exceeds the data area")
-    blocks = mr_install_blocks()
+    need(MR_MAX_ENTRIES * 4 <= MR_OUT_LEN - MR_DATA_OFF,
+         "the mode-1 entry cap exceeds the data area")
+    if L1READ:
+        need(len(MR_IMAGE_WORDS) * 4 == MR_IMAGE_LEN, "the L1-read image length drifted")
+        need(MR_DATA_OFF + 4 * MR1_ARG1 <= MR_OUT_LEN, "the L1-read capture exceeds the output")
+        need(all(MR1_ARG0 <= va < 0x3F005080 for va, _c in MR1_SPANS),
+             "an L1-read span left the table")
+    blocks = mr_install_blocks()

--- hunk 3 ---
-    for i, w in enumerate(MR_IMAGE_WORDS[:len(MR_IMAGE_WORDS) - 6]):
+    for i, w in enumerate(MR_IMAGE_WORDS[:len(MR_IMAGE_WORDS) - MR_POOL_WORDS]):

--- hunk 4 ---
-    need(MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 2] == 0x4005B90C or
-         MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 1] == 0,
-         "the tail literal drifted")
+    if L1READ:
+        idx = MR_IMAGE_WORDS.index(0x4005B90C) if 0x4005B90C in MR_IMAGE_WORDS else -1
+        need(0 <= idx <= len(MR_IMAGE_WORDS) - 5
+             and MR_IMAGE_WORDS[idx - 1] == 0xE320F000
+             and MR_IMAGE_WORDS[idx - 2] == 0xE59FF000,
+             "the tail literal drifted")
+    else:
+        need(MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 2] == 0x4005B90C or
+             MR_IMAGE_WORDS[len(MR_IMAGE_WORDS) - 1] == 0,
+             "the tail literal drifted")

--- hunk 5 ---
-    if mode != 0:
-        print(f"REFUSING: the amended Stage-1 image implements mode 0 only "
-              f"(mode {mode} needs a later, separately-placed payload)")
-        return 2
+    if mode not in (0, 1):
+        print(f"REFUSING: unknown memread mode {mode}")
+        return 2
+    if L1READ:
+        print(f"# T-258 mode-1 L1-read image: {len(MR1_SPANS)} spans, {MR1_ARG1} words, "
+              f"table VA {MR1_ARG0:#010x}; the spans are image constants (not host words)")

--- hunk 6 ---
-    if mode == 0 and count >= 1:
+    if mode == 1 and count == MR1_ARG1:
+        add("the duplicated L1[0x40E] word agrees (DATA[0x1F] == DATA[0x31])",
+            data[0x1F] == data[0x31], f"{data[0x1F]:#010x} / {data[0x31]:#010x}")
+    if mode == 0 and count >= 1:

--- hunk 7 ---
-    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,
+    ap.add_argument("--memread-l1", action="store_true",
+                    help="T-258 mode-1 L1 read: the mode-1 image at layout B; reads the four "
+                         "runtime L1 spans through the measured TTBR0 (implies --memread-b)")
+    ap.add_argument("--stage", type=int, choices=(1, 2, 3), default=1,

--- hunk 8 ---
-    if args.memread_b:
-        args.memread = True
-        use_memread_layout_b()
+    if args.memread_l1:
+        args.memread_b = True
+    if args.memread_b:
+        args.memread = True
+        use_memread_layout_b()
+        if args.memread_l1:
+            use_l1_image()

--- hunk 9 ---
-    if args.memread:
-        if args.stage != 1:
+    if args.memread:
+        if args.memread_l1:
+            mem_mode, mem_arg0, mem_arg1 = 1, MR1_ARG0, MR1_ARG1
+        elif args.stage != 1:

--- hunk 10 ---
-        if args.stage == 1:
-            mem_mode, mem_arg0, mem_arg1 = 0, 0, 0
+        elif args.stage == 1:
+            mem_mode, mem_arg0, mem_arg1 = 0, 0, 0
```

---

## 7. R6 — the contract wording for the Stage-2 owner proposal (W6-style)

### 7.1 What the round is

One owner-approved round, one command: `--plan --memread-l1` → `--run --memread-l1 --i-understand-this-is-owner-gated` (plan hash `a90068b0…3decab`). One merged pop under `0x40002740` and one payload pop under `0x40E4EF10`. The payload reads **50 words** of the runtime L1 table at VA `0x3F004000` (L1[0x000..0x00F], L1[0x3F0], L1[0x400..0x41F], L1[0x40E] twice) and writes them into the unchanged output region `[0x40E4EB00,0x40E4ECA0)`.

### 7.2 The expected descriptor shapes (a mismatch is a **finding**, not a silent pass)

The captured words must decode as A32 first-level descriptors. The specific expectations, from T-218/F69 and the slice:

| Slot | Expected shape | Alternatives that are still consistent | A word outside these is a finding |
|---|---|---|---|
| L1[0x000] | page table `0x3F006001` (bits[1:0]=`01`, base `0x3F006000`) | an identity section/1 MB mapping (base 0, e.g. `0x0001D406`) | any other base; a fault (`00`) |
| L1[0x001..0x00F] | `0` (unwritten by the reachable builder — Boot-ROM content, UNKNOWN) | further valid descriptors | a reserved descriptor (`11` at L1) |
| L1[0x3F0] | page table `0x3F006401` (base `0x3F006400`) | identity section base `0x3F0` (e.g. `0x3F015406`) | any other base; a fault |
| L1[0x400..0x41F] | identity sections: base = index << 20, attrs `0x1D406` or `0x15406` (e.g. `0x40E15406`) | other Normal/Device attributes with the same base (record them) | a base ≠ index |
| L1[0x40E] | `0x40E15406` (T-218) or `0x40E1D406` (the in-slice attrs immediate): **section, base 0x40E, domain 0, AP[1:0]≠00, XN=0** | — | base ≠ 0x40E, XN=1, AP=00, Device/Strongly-ordered |

Decode rules used for the report (and to be applied to the capture): section = bits[1:0]=`10`, base = bits[31:20], domain = bits[8:5], AP[1:0] = bits[11:10], AP[2] = bit 15, XN = bit 4, TEX/C/B = bits[14:12]/3/2; page table = bits[1:0]=`01`, base = bits[31:10]; **for an L2 large page addressed later: XN = bit 15, AP[2] = bit 9, AP[1:0] = bits[5:4], no domain field**. With `TRE=0`, `TEX=101` is Normal (`1BB` row); `TEX=000 C=0 B=0` is Strongly-ordered and `(000,0,1)/(001,0,1)/(010,0,0)/(010,0,1)` are Device (T-226).

### 7.3 The outcome text

**PASS** — "One round, one payload pop. `counter = 0x5A5A0003` (seed+3, the remount pattern), `RES_STATE = 1`, `RES_MAGIC = "READ"`, `RES_COUNT = 50`, `RES_SUM` equals the host's own sum over the 50 captured words, `RES_ARG0/RES_ARG1` echo `0x3F004000`/`50`, and `DATA[31] == DATA[49]`. The 50 words decode as first-level descriptors matching §7.2: `L1[0x3F0]` is a page table at `0x3F006400` (or an identity section base `0x3F0`), so the table's own VA `0x3F004000` is mapped; `L1[0x40E]` is a section with base `0x40E`, domain 0, AP[1:0]≠00, XN=0 and a Normal memory type. The capture is byte-identical after the reseat, the code first/last blocks are unchanged at every check, the hook family is restored and verified before every reseat, and `EXIT=0`."

**INCONCLUSIVE** — "The counter did not move (no freed node; the hook never ran), or it moved but `RES_STATE` stayed `0` (the payload ran on a non-first invocation). The request pre-state and the code blocks were verified before the pop; re-plan the round and do **not** retry blindly."

**FAIL** — "Hang or reboot before the capture. Power-cycle; the state is volatile. Record the phase from the log (pre-pop / post-pop) and whether the reboot followed the payload pop. **The pre-declared abort risk (§3.5) is the expected cause if the reboot follows the first `ldr`**: the runtime `L1[0x3F0]` did not map its own VA. No persistent damage is expected; the storage is untouched and the hook slot is RAM."

**ANOMALY** — "The counter moved and the result disagrees with the request: `RES_COUNT` ≠ 50, `RES_SUM` ≠ the host sum, an echo mismatch, the magic missing, `DATA[31]` ≠ `DATA[49]`, the capture changed after the reseat, or the code first/last block changed at the merged pop. Stop, capture the numbers, do not run another pop."

**Descriptor-shape clause (must travel with every outcome):** "The captured L1 words are the evidence, not a confirmation of the template. A word that does not decode as §7.2 describes is reported as a **finding**: e.g. `L1[0x40E]` with base ≠ `0x40E` means the section is not the one the in-image rule produces; `L1[0x3F0]` that is a fault means the table's own VA is unmapped and Stage 3 cannot proceed; a Device memory type on `L1[0x40E]` would make in-place execution of the 0x1027 window architecturally unpredictable even with XN=0. None of these is a silent pass."

**Acceptance gate for Stage 3:** only if `L1[0x3F0]` is a page table or an identity section base `0x3F0` **and** `L1[0x40E]` decodes as a section base `0x40E` with XN=0 and a Normal type. Otherwise Stage 3 does not run.

---

## 8. Corrections and residuals (scoped)

### 8.1 T-249 §2.1/§7.4: the first table's L2 entries are `0x00005615`, not `0x3F005615`

`0x400010A4 movw r1,#0x5615` and the loop at `0x400010A8..BC` stores **`r1`** into `PA 0x3F006000..0x3F00603C`. `0x00005615` is a 64 KB large page with base bits[31:16] = `0x0000`, and all 16 L2 entries are identical, so under the reachable builder the first 1 MiB of VA is a 16-way alias onto **PA `0x00000000..0x0000FFFF`** (in particular VA `0xB34` → PA `0xB34`), not onto PA `0x3F000000..`. The second table (`0x3F005415`, base `0x3F000000`) is the one that matters here and does reproduce. **Consequence:** T-249 §2.1's "VA `0xB34` → PA `0x3F000B34`" and its Stage-3 first-target reasoning should be re-checked before any Stage-3 proposal; it is **not** load-bearing for T-258 (the L1 read uses `L1[0x3F0]`, which is the `0x3F005415` table). Recorded as a scoped correction to be logged by the lead, not as a change to a T-249 grade.

### 8.2 The T-249 helper `decode_l2_large_page` uses first-level field positions

It reads XN from bit 4 and a "domain" from bits[8:5]. At L2 a 64 KB large page has XN at bit 15, AP[2] at bit 9, AP[1:0] at bits[5:4], and **no domain field**. For `0x3F005415` the helper would report XN=1 (bit 4 is AP[0]); the L2 layout gives XN=0. T-249's A5 claim used only the descriptor *type* and *base* (`0x3F005615`/`0x3F000000`), so no T-249 grade moves, but any future attribute use of that helper must be corrected. This report uses its own explicit L2 decoder.

### 8.3 `0x15406` vs `0x1D406`

T-218's computed template `0x40E15406` is **not** a literal anywhere in the APP slice; the in-slice section-attributes immediate is `0x0001D406` (three pool sites, e.g. `0x400031FC`), i.e. AP[2]=1 (read-only) with S=1. T-218's template differs only in AP[2]. Both decode to a PL1-readable Normal identity section, and the live word decides. The contract lists both shapes (§7.2).

### 8.4 Remaining uncertainty

1. **The runtime `L1[0x3F0]` content** — the read is the test (§3.4). Until it runs, R2's runtime half is CONDITIONAL.
2. **The chip-rev gate** on the reachable builder (`[0x10000100] == 0`) — if it was skipped, the table is the Boot-ROM's; the measured `TTBR0 = 0x3F00404A` and the running image's 0x40E execution are consistent with either.
3. **The `L1[0x001..0x00F]` content** is Boot-ROM territory and UNKNOWN; the round captures it as evidence.
4. **The 64 KB L2 large page's XN bit position** (bit 15) is asserted from the ARMv7 short-descriptor layout, not re-derived here from a quoted table; it is **irrelevant to the read permission**, and the live L1 capture cannot see an L2 entry (only an L2 read would). Low consequence.
5. **The T-249 helper's L2 decode** (8.2) — not exercised by T-258, flagged for the lead.

---

## 9. Reproduction

```sh
python3 -I scripts/disassembly/t258_l1_read_payload.py             # 95 checks, full report
python3 -I scripts/disassembly/t258_l1_read_payload.py --check     # failures + summary
python3 -I scripts/disassembly/t258_l1_read_payload.py --no-clang  # if clang is unavailable
python3 -I scripts/disassembly/t258_l1_read_payload.py --print-words
python3 -I scripts/disassembly/t258_l1_read_payload.py --print-patch   # the 10 hunks
python3 -I scripts/disassembly/t258_l1_read_payload.py --tool <copy>  # post-apply state, staged copy
```

The script fails closed on the slice SHA-256/size and the index SHA-256; it rebuilds the image, re-derives the placement and the map from the bytes, applies the amendment **in memory** (and to temp copies of both the baseline and the patched source for the CLI battery, including the three check-image paths), and runs the stub round with the real image words. With `--tool` it verifies a staged **already-amended** copy (the baseline is rebuilt by reverse-applying the hunks). Two runs are byte-identical. It writes nothing outside a temp directory and reads the tool read-only.

**Hashes:** image `d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049` (416 B); script `248dc40fe776f3aed4179216a9d9ce804016256f408de7267b159d50a0fe9b60`; new plan `a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab`.

---

## 10. Single best next experiment

**Apply §6.1 (ten hunks), re-pin `--plan --memread-l1` to `a90068b0…3decab`, and propose the Stage-2 round as the next owner-approved live stage.** One round, one merged pop, one payload pop: it reads the four runtime L1 spans in a single pass, settles T218-9 (`L1[0x40E]`), closes the F69/§3.1 map question for the table's own VA, and returns the descriptors that gate every later read — with the abort risk pre-declared (§3.5) and all four outcome texts fixed in advance (§7.3). Do not combine it with any Stage-3 read or host file operation; the request block, the 26-block capture and the sentinel read are the whole round.

---

## 11. Proposed canonical changes (lead-only; nothing here is promoted)

1. **XHF-443 evidence link:** this report at its commit, plus the two hashes: image `d5e0e2a6…b2c0` (416 B) and new plan `a90068b0…3decab`; grade R1–R6 as above (R2's runtime half CONDITIONAL until the round).
2. **A correction record (§8.1):** T-249's "VA `0xB34` → PA `0x3F000B34`" does not reproduce — the first table's L2 entries are `0x00005615` (base 0). It does not change a T-249 grade, but it must be visible before any Stage-3 proposal that reads the low-VA service.
3. **A follow-up for the T-249 helper (§8.2):** `decode_l2_large_page` should use the L2 positions (XN bit 15, AP[2] bit 9, AP[1:0] bits[5:4], no domain field); no current grade depends on it.
4. **A correction record for the rev-1 amendment (§6.0):** the rev-1 spec broke the mode-0 check-image paths; the rev-2 spec gates the layout checks on `L1READ` and the script now covers the three check-image paths and the post-apply state. The plan/check hashes did not catch it; the suite battery did.
5. **The Stage-2 proposal package:** the tool amendment (§6.1) applied by the lead, the plan hash re-pinned, and the §7.3 contract text with §3.5's abort clause. The round remains behind the owner approval gate.
