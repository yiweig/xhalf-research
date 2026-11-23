# T-195 — ID-`0x200` producer sweep: all 53 direct dispatcher call sites

**Task:** T-195 (Linear `XHF-350`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); offline,
read-only static analysis. No device, no hardware, no network, no emulation, no writes under
`firmware/`. **The UPD slice was not opened.** No T-194 file was read or touched. Nothing here is
promoted — the lead owns canonical grades.

**Question (one, falsifiable).** T-192 (sealed @ `6243a1c`) left the provenance of the RAM
callback slot `[0x4138E5C4+8]` (S2+8) at the message interface: the only static writer
`0x4038E0E8` stores a word of message ID `0x200`'s payload, and the slot is `blx`-called from
`0x4038D81C`/`0x4038D8F8` guarded by `cmp r3,#0`. 41 of the 53 direct call sites to the
dispatcher `0x4038DDB0` were unindexed/large. This task resolves the message ID (`r0`) and
payload (`r1`) at **every** direct site and classifies each per T-192's stop conditions:
(i) constant ID ≠ `0x200`; (ii) ID `0x200` with a known payload word, traced and classified;
(iii) runtime data with a named producer interface. Fork: PASS-no-host-producer /
PASS-host-producer / INCONCLUSIVE.

---

## 0. Outcome

**(a)–(c): PASS. (d) Verdict: PASS-no-host-producer, scoped to the 53 direct call sites.**

| Result | Value |
|---|---|
| Direct call sites (B/BL) | **53** = 12 indexed + 41 unindexed — matches T-192 exactly |
| Sites with a **constant ID ≠ 0x200** | **52** (10 distinct IDs: `0x100,0x101,0x102,0x105,0x180,0x201,0x300,0x500,0x501,0x600`) |
| Sites with **ID = 0x200** | **1** — `0x405E67CC`, payload pointer a static literal `0x405E6688` |
| Sites with a **runtime/TOP ID** | **0** |
| Verdict | **PASS-no-host-producer** — no host-influenced ID-`0x200` producer among the direct sites |

**Mechanical recomputation that differs from T-192 §4.5 / T192-C6.** The slot receives the
*caller's `r1` value*, not `[caller's r1]`. For the one producer those differ by exactly one
dereference:

```
payload pointer passed by 0x405E67CC :  r1 = 0x405E6688          (literal at 0x405E67D8)
[0x405E6688]                         :      0xE92D4038          (first instruction of FUN_405e6688)
value stored to S2+8 by 0x4038E0E8   :      0x405E6688          (the pointer, not its target word)
```

`0x4038E0E0` is `ldr r1,[r3]` where `r3` is the **address of the first push's `r1` stack slot**
(`add r3,sp,#0x24`; mechanics in §5). It is not a dereference of the payload pointer. The
byte observations in T-192 (`[0x405E6688] = 0xE92D4038`, `r1 = 0x405E6688`) are reproducible;
the data-flow conclusion drawn from them in T-192 §4.5 ("stores the instruction word") is not.
Consequently the slot's static provenance is stronger than T-192 could state: **S2+8 is
installed with an in-image function entry (`FUN_405e6688`), not arbitrary runtime data and not
an instruction word.** This is still **not** one of the five chain addresses
(`0x400DFE10`, `0x400DFD78`, `0x40207B60`, `0x400DEC84`, `0x40402574`), so the mount arm's
off-chain conclusion is unaffected. What changes is the *static reading of the slot*: its only
intra-slice direct producer writes an in-image function entry, so the static, intra-slice
reading of the S2 edge is off-chain. The edge is still runtime-conditional on no other producer
writing the slot, which is why the residual below stays open.

**Residual (named, not closed):** indirect/computed calls to the dispatcher, other-core/IPC
producers, other images. Static indirect-target construction is bounded below (§8): no literal,
no raw dword, no adjacent MOVW/MOVT pair in the slice builds `0x4038DDB0`.

**No file of another agent was edited; T-192's report and grades are untouched.** The lead and
an independent validator should reconcile the §0 recomputation with T192-C6 before any grade
change.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| Size / VA range | 14,910,464 B (`0xE38400`); `[0x40000000,0x40E38400)` under the **PROVISIONAL** mapping |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed by the script; hard exit 2 on mismatch |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (re-hashed; hard exit on mismatch) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (hash-pinned slice, literal census); Capstone 5.0.7 (ARM/A32, little-endian, detail on) + independent raw-word masks in the task script for B/BL/BLX-imm/BX, LDR-literal, MOV/MOVW, POP-PC, LDR-PC |
| Command | `python3 scripts/disassembly/t195_id200_producer_sweep.py` → **30 PASS, 0 FAIL, exit 0** |
| Determinism | two runs byte-identical (`diff` empty) |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (T-157/160/164/180/185/186/190). Bounded A32 decoders with independent mask checks are sufficient and are cross-checked against Capstone. Documented limitation, not a silent substitution. |

**Address convention.** `VA = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the
physical load address is UNKNOWN). Ranges are **end-exclusive** `[start,end)`. `S2 = 0x4138E5C4`
lies beyond the slice end `0x40E38400`, so it is a RAM structure and the image supplies no
initial field value.

---

## 2. Method — per-site argument-provenance model

1. **Census.** Scan every aligned word for the raw A32 B/BL mask (`cond≠0xF`, bits27:25=`101`)
   with `branch_target == 0x4038DDB0`; count BLX(immediate) targets as a separate class (zero),
   and count register-indirect `bx`/`blx` words near the sites as the named blind spot.
2. **Local CFG per site.** Decode `[entry_hint-0x2000, site+0x10)` (or `[site-0x2000, …)` when
   no entry hint is found). Leaders: window start, the site, every decoded in-window branch
   target, every instruction after a branch/return, and the containing index record's entry.
   Successors implement A32 B, BL, conditional B, BX, BLX(reg), `pop {…,pc}`, `ldr pc,[…]`.
   Entry hints exist for **53/53** sites (12 from the index, 41 from a backward `push {…,lr}`
   prologue scan bounded at `0x2000`).
3. **Backward reaching definitions.** For `r0` (ID) and `r1` (payload) immediately before the
   call, walk the CFG backwards. A path stops at its first un-conditional write to the register;
   conditional writes are recorded but the walk continues (a conditional write never proves a
   constant). A predecessor-less block is a **boundary** — the value then becomes TOP.
4. **Constant resolution.** A value is claimed constant only when **every** modelled path
   supplies the same un-conditional constant and no path hits a boundary. `MOV/MOVW/MOVT/MVN`,
   `MOV reg` chains, PC-relative `LDR`, `ADD/SUB/RSB/AND/ORR/EOR/BIC`, shifts, and loads from a
   constant in-image address are evaluated; everything else (stack loads, RAM fields, call
   returns, entry arguments) is TOP. Two sites have two agreeing definitions (`0x405235B0`,
   `0x405E2D84`); they are accepted only because both defs are un-conditional `mov r0,#0x300`.
5. **Independent raw-word re-decode.** Every constant ID is re-derived without Capstone by
   mask-decoding `MOV-imm`/`MOVW` and following `MOV reg` / `LDR-literal`: **51/53** confirmed
   directly; the remaining two are the agreeing two-def merges (control m6). No disagreement.
6. **Interface naming.** For a TOP value the reaching definitions are printed with their
   instructions; that *is* the named producer interface.

**Why this model is sound in the conservative direction.** Sub-block branches from outside the
window, computed targets and runtime data can only make the resolver report TOP; the model
cannot manufacture a constant along a path it has not followed, because a constant requires a
dominating un-conditional definition on **all** modelled paths and forbids any boundary hit.

---

## 3. Claim index

| ID | Claim | Verdict |
|---|---|---|
| T195-C0 | Provenance: slice + index hashes, end-exclusive ranges, tool versions, determinism, exit status | **PASS** |
| T195-C1 | The census is 53 direct B/BL sites (12 indexed, 41 unindexed), zero BLX-immediate; no literal, raw dword or adjacent MOVW/MOVT pair builds `0x4038DDB0` | **PASS (scoped)** |
| T195-C2 | 52/53 sites pass a constant ID ≠ `0x200`; 51 raw-word-confirmed, 2 are two-def merges that both pass `0x300` | **PASS** |
| T195-C3 | Exactly one site passes ID `0x200`: `0x405E67CC` in `FUN_405e67b8`, `r0` ← `0x405E67C8 mov r0,#0x200`, `r1` ← literal `0x405E67D8 = 0x405E6688` | **PASS** |
| T195-C4 | The dispatcher stores the caller's `r1` **value** into S2+8 (`ldr r1,[r3]` reads the push#1 r1 slot; `str r1,[r2,#8]`), so S2+8 = `0x405E6688`; `[0x405E6688]=0xE92D4038` is the callee's first instruction, not the stored value | **PASS** (contradicts T-192 §4.5's interpretation; observations reproduce) |
| T195-C5 | `0x405E6688` is an indexed in-image function entry (`FUN_405e6688`), has exactly one literal reference (the producer's pool word) and no direct BL caller in the index | **PASS (observation)** |
| T195-C6 | The installed payload word is internal/static (an image address loaded from a pool), not host-influenced and not shell-composed; the adjacent `r2`/`r3` payload words are also static image pointers | **PASS** |
| T195-C7 | Fork verdict: **PASS-no-host-producer**, scoped to the 53 direct sites; residual = indirect/computed callers, other-core/IPC producers, other images | **PASS (verdict applied)** |
| T195-C8 | Scoped negatives and blind spots are stated with their search patterns and tool limits | **PASS** |

---

## 4. (a) The 53-site argument sweep

Raw census output (one line per site; `ID evidence` is the dominating definition of `r0`,
`payload evidence` the dominating definition of `r1`; `TOP` = runtime under the model in §2):

| site | form | containing | ID | ID evidence | payload ptr | payload evidence | class |
|---|---|---|---|---|---|---|---|
| `0x4031d624` | B | unindexed | 0x00000300 | 0x4031d614 mov r0, #0x300 | TOP | def 0x4031d618 mov r1, r4 not constant | (i) |
| `0x4031d6e0` | BL | unindexed | 0x00000300 | 0x4031d6d8 mov r0, #0x300 | TOP | def 0x4031d6d0 ldr r1, [sp, r4, lsl #2] not constant | (i) |
| `0x4031da54` | BL | unindexed | 0x00000201 | 0x4031da4c movw r0, #0x201 | 0x00000001 | 0x4031da48 mov r1, #1 | (i) |
| `0x4031dac0` | BL | unindexed | 0x00000201 | 0x4031dabc movw r0, #0x201 | TOP | def 0x4031dab8 mov r1, r4 not constant | (i) |
| `0x4038e29c` | BL | unindexed | 0x00000300 | 0x4038e298 mov r0, #0x300 | 0x00000001 | 0x4038e290 mov r1, #1 | (i) |
| `0x4038e2ec` | BL | unindexed | 0x00000180 | 0x4038e2e8 mov r0, #0x180 | 0x00000001 | 0x4038e2e0 mov r1, #1 | (i) |
| `0x4038e3c4` | BL | unindexed | 0x00000180 | 0x4038e3c0 mov r0, #0x180 | 0x00000000 | 0x4038e3b8 mov r1, #0 | (i) |
| `0x404d9730` | B | FUN_404d9700 `0x404d9700` | 0x00000101 | 0x404d9724 movw r0, #0x101 | 0x00000000 | 0x404d9728 mov r1, #0 | (i) |
| `0x4051d7f0` | BL | unindexed | 0x00000105 | 0x4051d7ec movw r0, #0x105 | 0x00000001 | 0x4051d7e8 mov r1, #1 | (i) |
| `0x405234d0` | BL | unindexed | 0x00000100 | 0x405234c8 mov r0, #0x100 | 0x00000100 | 0x405234cc mov r1, r0 | (i) |
| `0x40523534` | BL | unindexed | 0x00000201 | 0x4052352c movw r0, #0x201 | 0x00000000 | 0x40523530 mov r1, #0 | (i) |
| `0x405235b0` | BL | unindexed | 0x00000300 | 0x40523584 mov r0, #0x300 (2 defs agree) | TOP | conflicting defs: 0x40523588 mov r1, #2; 0x405235a8 mov r1, #1 | (i) |
| `0x40523600` | BL | unindexed | 0x00000300 | 0x405235e4 mov r0, #0x300 | 0x00000002 | 0x405235fc mov r1, #2 | (i) |
| `0x40523618` | BL | unindexed | 0x00000300 | 0x405235e4 mov r0, #0x300 | 0x00000001 | 0x40523610 mov r1, #1 | (i) |
| `0x405c8990` | BL | unindexed | 0x00000300 | 0x405c898c mov r0, #0x300 | 0x00000000 | 0x405c8984 mov r1, r4 | (i) |
| `0x405c89a0` | BL | unindexed | 0x00000300 | 0x405c899c mov r0, #0x300 | 0x00000000 | 0x405c8994 mov r1, r4 | (i) |
| `0x405c89b0` | BL | unindexed | 0x00000300 | 0x405c89ac mov r0, #0x300 | 0x00000001 | 0x405c89a8 mov r1, #1 | (i) |
| `0x405c89dc` | BL | unindexed | 0x00000300 | 0x405c89d4 mov r0, #0x300 | 0x00000002 | 0x405c89d8 mov r1, #2 | (i) |
| `0x405c90a0` | BL | unindexed | 0x00000300 | 0x405c909c mov r0, #0x300 | 0x000000ff | 0x405c9094 mov r1, #0xff | (i) |
| `0x405c90c4` | BL | unindexed | 0x00000300 | 0x405c90a8 mov r0, #0x300 | 0x00000002 | 0x405c90c0 mov r1, #2 | (i) |
| `0x405c90e4` | BL | unindexed | 0x00000300 | 0x405c90a8 mov r0, #0x300 | 0x00000001 | 0x405c90dc mov r1, #1 | (i) |
| `0x405c9158` | BL | unindexed | 0x00000105 | 0x405c914c movw r0, #0x105 | TOP | conditional def 0x405c9154 moveq r1, #2 | (i) |
| `0x405cbb40` | B | FUN_405cbb0c `0x405cbb0c` | 0x00000102 | 0x405cbb2c movw r0, #0x102 | 0x00000003 | 0x405cbb30 mov r1, #3 | (i) |
| `0x405cbb80` | B | unindexed | 0x00000100 | 0x405cbb78 mov r0, #0x100 | TOP | def 0x405cbb70 uxth r1, r0 not constant | (i) |
| `0x405dd4e8` | B | FUN_405dd4e0 `0x405dd4e0` | 0x00000600 | 0x405dd4e4 mov r0, #0x600 | 0x405da53c | 0x405dd4e0 ldr r1, [pc, #4] | (i) |
| `0x405dfc58` | BL | unindexed | 0x00000500 | 0x405dfc54 mov r0, #0x500 | 0x000000c0 | 0x405dfc48 mov r1, #0xc0 | (i) |
| `0x405dfc68` | BL | unindexed | 0x00000501 | 0x405dfc5c mov r0, r4 | 0x000000c1 | 0x405dfc60 mov r1, #0xc1 | (i) |
| `0x405dfc78` | BL | unindexed | 0x00000501 | 0x405dfc6c mov r0, r4 | 0x000000c2 | 0x405dfc70 mov r1, #0xc2 | (i) |
| `0x405e2d2c` | BL | FUN_405e2a44 `0x405e2a44` | 0x00000100 | 0x405e2d24 mov r0, #0x100 | 0x00000100 | 0x405e2d28 mov r1, r0 | (i) |
| `0x405e2d84` | BL | FUN_405e2a44 `0x405e2a44` | 0x00000300 | 0x405e2d78 mov r0, #0x300 (2 defs agree) | TOP | conflicting defs: 0x405e2d7c mov r1, #1; 0x405e2d5c mov r1, #2 | (i) |
| `0x405e2e34` | BL | FUN_405e2a44 `0x405e2a44` | 0x00000201 | 0x405e2e30 movw r0, #0x201 | 0x00000000 | 0x405e2e2c mov r1, #0 | (i) |
| `0x405e67cc` | BL | FUN_405e67b8 `0x405e67b8` | 0x00000200 | 0x405e67c8 mov r0, #0x200 | 0x405e6688 | 0x405e67bc ldr r1, [pc, #0x14] | (ii) |
| `0x405e6814` | BL | FUN_405e67e4 `0x405e67e4` | 0x00000201 | 0x405e6810 movw r0, #0x201 | 0x00000000 | 0x405e680c mov r1, #0 | (i) |
| `0x406149fc` | BL | unindexed | 0x00000501 | 0x406149f8 movw r0, #0x501 | 0x00000001 | 0x406149f0 mov r1, #1 | (i) |
| `0x40614a0c` | BL | unindexed | 0x00000500 | 0x40614a08 mov r0, #0x500 | 0x00000081 | 0x40614a00 mov r1, #0x81 | (i) |
| `0x40614a1c` | BL | unindexed | 0x00000500 | 0x40614a18 mov r0, #0x500 | 0x00000082 | 0x40614a10 mov r1, #0x82 | (i) |
| `0x40614a2c` | BL | unindexed | 0x00000500 | 0x40614a28 mov r0, #0x500 | 0x00000083 | 0x40614a20 mov r1, #0x83 | (i) |
| `0x40614a3c` | BL | unindexed | 0x00000500 | 0x40614a38 mov r0, #0x500 | 0x00000084 | 0x40614a30 mov r1, #0x84 | (i) |
| `0x40614a4c` | BL | unindexed | 0x00000500 | 0x40614a48 mov r0, #0x500 | 0x00000086 | 0x40614a40 mov r1, #0x86 | (i) |
| `0x40614a5c` | BL | unindexed | 0x00000500 | 0x40614a58 mov r0, #0x500 | 0x00000087 | 0x40614a50 mov r1, #0x87 | (i) |
| `0x40614a6c` | BL | unindexed | 0x00000500 | 0x40614a68 mov r0, #0x500 | 0x00000085 | 0x40614a60 mov r1, #0x85 | (i) |
| `0x4061b0cc` | BL | unindexed | 0x00000501 | 0x4061b0c8 movw r0, #0x501 | 0x00000001 | 0x4061b0c0 mov r1, #1 | (i) |
| `0x4061b0dc` | BL | unindexed | 0x00000500 | 0x4061b0d8 mov r0, #0x500 | 0x00000081 | 0x4061b0d0 mov r1, #0x81 | (i) |
| `0x4061b0ec` | BL | unindexed | 0x00000500 | 0x4061b0e8 mov r0, #0x500 | 0x00000082 | 0x4061b0e0 mov r1, #0x82 | (i) |
| `0x4061b0fc` | BL | unindexed | 0x00000500 | 0x4061b0f8 mov r0, #0x500 | 0x00000083 | 0x4061b0f0 mov r1, #0x83 | (i) |
| `0x4061b10c` | BL | unindexed | 0x00000500 | 0x4061b108 mov r0, #0x500 | 0x00000084 | 0x4061b100 mov r1, #0x84 | (i) |
| `0x4061b11c` | BL | unindexed | 0x00000500 | 0x4061b118 mov r0, #0x500 | 0x00000086 | 0x4061b110 mov r1, #0x86 | (i) |
| `0x4061b12c` | BL | unindexed | 0x00000500 | 0x4061b128 mov r0, #0x500 | 0x00000087 | 0x4061b120 mov r1, #0x87 | (i) |
| `0x4061b140` | B | unindexed | 0x00000500 | 0x4061b134 mov r0, #0x500 | 0x00000085 | 0x4061b138 mov r1, #0x85 | (i) |
| `0x40684d28` | BL | FUN_40684974 `0x40684974` | 0x00000300 | 0x40684d24 mov r0, #0x300 | 0x00000000 | 0x40684d1c mov r1, #0 | (i) |
| `0x40684d38` | BL | FUN_40684974 `0x40684974` | 0x00000300 | 0x40684d34 mov r0, #0x300 | 0x00000000 | 0x40684d2c mov r1, #0 | (i) |
| `0x40684d48` | BL | FUN_40684974 `0x40684974` | 0x00000300 | 0x40684d44 mov r0, #0x300 | 0x00000001 | 0x40684d40 mov r1, #1 | (i) |
| `0x40684d74` | BL | FUN_40684974 `0x40684974` | 0x00000300 | 0x40684d6c mov r0, #0x300 | 0x00000002 | 0x40684d70 mov r1, #2 | (i) |

**ID histogram (53 sites):** `0x300`×18, `0x500`×15, `0x201`×5, `0x501`×4, `0x100`×3,
`0x105`×2, `0x180`×2, `0x101`×1, `0x102`×1, `0x600`×1, **`0x200`×1**.

**Shapes (observations only; no role claim).**
* `0x500`/`0x501` with `r1 ∈ {0x81…0x87}` and `r2` = an in-image code pointer appears twice —
  `0x406149FC` + `0x40614A0C–0x40614A6C` (8 sites) and `0x4061B0CC–0x4061B140` (8 sites). Two
  parallel sets of eight registrations of the same sub-IDs, each passing a different handler
  pointer. Their IDs are never `0x200`, so they cannot write S2+8; their `r2` code pointers do
  not reach S2+8.
* `0x300` (18 sites) always with a small integer `r1` (0,1,2,0xff) and often a third argument
  from an in-image pool; `0x201` (5 sites) always with `r1 = 0`.
* `0x4031D6xx` are `B` tail calls out of switch-like stubs; `0x405CBB40` and `0x405DD4E8` are
  `B` tail calls after a `pop`, with the arguments set just before the pop.

---

## 5. (b) Payload-origin traces

### 5.1 Trace A — the only ID-`0x200` path (all links verified)

| # | Link | Grade | Evidence |
|---|---|---|---|
| A1 | `r0 = 0x200` at the call | **DIRECT** | `0x405E67C8 mov r0,#0x200` (raw `0xE3A00C02`), `0x405E67CC bl 0x4038DDB0` |
| A2 | `r1 = 0x405E6688` | **DIRECT** | `0x405E67BC ldr r1,[pc,#0x14]`; PC arithmetic `0x405E67BC+8+0x14 = 0x405E67D8`; `[0x405E67D8] = 0x405E6688` |
| A3 | dispatcher forwards caller `r0`/`r1` to stack slots | **DIRECT** | `0x4038DDB0 push {r0-r3}` (n=4), `0x4038DDB4 push {r0,r1,r2,r4-r7,lr}` (n=8) ⇒ `sp2 = sp0-0x30`; `0x4038DDB8 ldr r2,[sp,#0x20]` = caller r0; `0x4038DDC0 add r3,sp,#0x24` = &caller-r1-slot. Controls m1–m4 compute this from the raw register lists. |
| A4 | ID compare selects the writer | **DIRECT** | `0x4038DE3C cmp r2,#0x200` (`0xE3520C02`), `0x4038DE40 beq 0x4038E0E0` (`0xA0000A6` → `0x4038DE40+8+0xA6*4`). Control m8: the writer block is the target of **exactly one** B/BL in the whole slice — this compare; m11: no raw dword and no BLX-immediate reaches it either. |
| A5 | slot gets the caller's `r1` **value** | **DIRECT** | `0x4038E0E0 ldr r1,[r3]` (`0xE5931000`) — r3 is the address of the r1 slot, so this loads the value `0x405E6688`; `0x4038E0E4 ldr r2,[pc,#0x11c]` → `[0x4038E208] = 0x4138E5C4` (S2); `0x4038E0E8 str r1,[r2,#8]` (`0xE5821008`) ⇒ `S2+8 = 0x405E6688`. Control m5: no instruction on the compare path `[0x4038DDC4,0x4038DE40)` writes `r3` (`0x4038DDC8 str r3,[sp,#4]` only stores it). Control m9: the dispatcher's only indirect transfer is the `bx lr` epilogue at `0x4038E200`. |
| A6 | the stored word is an image address | **DATA FLOW** | `0x405E6688` is inside `[0x40000000,0x40E38400)`; index record `FUN_405e6688 [0x405E6688,0x405E67B0)`; its first word is `0xE92D4038 = push {r3,r4,r5,lr}` |
| A7 | `FUN_405e6688` has no other static reference | **DATA FLOW (index-scoped)** | index `callers(0x405E6688) = []` (index records direct `BL`/`BLX(imm)` only); the only literal reference in the slice is the producer's pool word (`xhalf.literal_refs` → site `0x405E67BC`, pool `0x405E67D8`, control m10); one raw dword occurrence. So the only static route to this function is the registration literal; any call of it must go through the slot (whose `blx` target is a runtime load). |
| A8 | producer reachability / execution order | **UNKNOWN** | whether `FUN_405e67b8` runs before the `blx` is a runtime fact (non-goal) |
| A9 | any other ID-`0x200` producer | **UNKNOWN (blind spot)** | indirect/computed callers, other cores/IPC, other images — §8 |

**Payload-word classification (stop condition ii).** The stored word is `0x405E6688`, an **internal,
static image address** taken from a literal pool. It is not host-influenced and not
shell-composed: nothing between the pool word and the store transforms it (A2→A5 are `ldr`/`str`
only). `[0x405E6688] = 0xE92D4038` is the first instruction of the installed function; it is
**not** the value written to the slot, and it matters only if some code dereferences the slot
(the two `blx` sites call it, which does not dereference it).

### 5.2 Adjacent install in the same message (context, not a called slot)

The ID-`0x200` handler continues after the store: `0x4038E0EC ldmib r3,{r0,r1}` loads caller
`r2`/`r3` (`0x405E6430`, `0x405E6370`), then `0x4038E0F0 bl 0x401BA994`. That callee does
`0x401BA994 ldr r3,[pc,#8]` → pool `0x401BA9A4 = 0x40D79270`; `ldr r3,[r3,#0x30]` =
`[0x40D792A0] = 0x40FC7C6C`; `stmib r3,{r0,r1}` ⇒ `[0x40FC7C70] = 0x405E6430`,
`[0x40FC7C74] = 0x405E6370`. `0x40FC7C6C` lies beyond the slice end, so this is a RAM object.
Both stored words are **static image addresses** (the two functions whose indexed strings are
`usbUVCStartCb …` and `usbUVCStopCb …`; strings are hints, not role proofs). This is recorded as
adjacent context: it does not write S2+8 and I did not attempt to prove that object is ever
called.

---

## 6. (c) Per-site classification

| Class | Sites | Meaning |
|---|---:|---|
| **(i)** constant ID ≠ `0x200` | **52** | The dispatcher's ID compare cannot reach the S2+8 writer (m8: the writer block is entered only from the `0x200` compare; m9: no indirect jump into it). The payload recorded in the table is therefore inert for this question; where it is TOP the reason is printed. |
| **(ii)** ID `0x200`, known payload word | **1** (`0x405E67CC`) | payload pointer `0x405E6688`, internal static image address (Trace A) |
| **(iii)** runtime ID with named interface | **0** | — |

Every one of the 41 formerly unindexed sites is in the table and classified; no site was
unreachable, unresolved or truncated. The two sites whose ID has two reaching definitions
(`0x405235B0`, `0x405E2D84`) both receive `0x300` on both paths (control m6).

---

## 7. (d) Verdict

**PASS-no-host-producer — scoped to the 53 direct call sites.**

* No direct call site delivers a runtime ID; 52 deliver a constant ≠ `0x200`, so they cannot
  write S2+8. The single `0x200` site delivers a static in-image function pointer.
* Therefore, **within this slice and for direct calls**, the S2+8 callback slot's provenance
  closes at the message interface with one concrete value: `S2+8 = FUN_405e6688`. That target is
  **not** one of the five chain addresses.
* This is a stronger statement than T-192 could make ("INCONCLUSIVE; runtime message data"):
  the slot's *static, intra-slice* content is now known. It does **not** make the runtime edge
  resolved: a producer outside the direct-call census could still deliver `0x200` with another
  `r1`, and the `blx` target remains a runtime load from the slot.

**Not applicable:** PASS-host-producer. No path was found that composes a host-influenced
pointer into a called slot; the only composed pointer install in this interface is a
compile-time constant.

**Residual uncertainty (explicit):** (1) indirect/computed calls to `0x4038DDB0`; (2) producers
on another core or via IPC; (3) other images; (4) runtime execution order/reachability, which is
out of scope and not a static claim.

---

## 8. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No direct call site passes a runtime ID | all **53** B/BL sites, local CFG + backward reaching definitions, entry hints for 53/53 | a branch into the window from outside at a non-leader address; a window > `0x2000` back (none needed: all defs were local) |
| N2 | Exactly one direct site passes ID `0x200` | same census; raw mask + Capstone agreement on all 53 | indirect/computed calls, other cores, other images |
| N3 | `0x405E67CC`'s `r1` is `0x405E6688` | `LDR`-literal pool word, single dominating def | self-modifying code (not observed); runtime write to the pool (not modelled) |
| N4 | S2+8 receives the caller's `r1` value, not `[r1]` | dispatcher prologue/slot arithmetic from raw register lists (m1–m4), the compare path's `r3` liveness (m5), the single B/BL entry to the writer block (m8, m11), no indirect jumps (m9) | none for these instructions; the claim is instruction-local |
| N5 | Within the dispatcher, the only store with displacement 8 is `0x4038E0E8` | dispatcher `[0x4038DDB0,0x4038E204)` | register-indexed stores with displacement 0 that compute +8 at runtime (none observed); stores in callees that receive S2 (T-192's escape check found none — cited, not re-derived) |
| N6 | No static pointer to the dispatcher exists | whole slice: LDR-literal census, raw dword scan, adjacent MOVW/MOVT pairs | a target computed by arithmetic from another base (e.g. `add rX,rY,#imm`); a table built at runtime; other images |
| N7 | The only static reference to `0x405E6688` is the producer's pool word | `xhalf.literal_refs` + raw dword scan | computed references; references from other images |

**Deliberately not claimed:** that `FUN_405e67b8` executes; that the `blx` sites execute; that
`FUN_405e6688` is a USB-UVC start/stop handler (PROVISIONAL reading from neighbouring strings
and the `r0 ∈ {1, r6}` call shape); that S2+8 is never written by another core; that the
adjacent object at `0x40FC7C6C` is ever called. The unequal S1/S2 addresses are RAM only under
the **PROVISIONAL** mapping; a different physical mapping moves them but not the field-offset
relations.

---

## 9. Alternatives considered

1. **"T-192's reading is right and the slot gets `0xE92D4038`."** It would require `r3` to *be*
   the payload pointer `0x405E6688` rather than the address of the argument slot. The prologue
   builds `r3` as the *address of the stack slot* that `push {r0-r3}` filled with caller `r1`;
   `[r3]` is therefore the caller's `r1` value. No instruction on the path replaces `r3` (m5),
   and the writer block has exactly one entry (m8). The `0xE92D4038` reading needs a second
   dereference that is not in the instruction stream.
2. **"The payload is a buffer, so the first word is data."** For a caller that passed a buffer
   pointer, `[r1]` would be payload data and `S2+8` would receive the *buffer pointer*, which is
   still what the code does. This producer passes an image address, so the installed value is a
   code address. The distinction between "buffer origin" and "callback origin" is made by the
   caller's `r1`, not by the dispatcher.
3. **"One of the 18 `0x300` sites could carry a computed ID."** No: every resolved site's `r0`
   has a single dominating un-conditional constant definition, 51 of them re-decoded from raw
   bits without Capstone, and the two multi-def sites agree on `0x300`.
4. **"The census misses a site because the dispatcher is called through a thunk."** A thunk would
   itself be one of the 53 sites (the `B` tail calls are exactly that shape). A thunk entered
   indirectly is the named blind spot (N6/A9), not a gap in the direct census.

---

## 10. Single best next experiment

**Question:** does any *other* dispatcher case install a caller-supplied pointer into a slot
that is later called?

**Why:** the S2+8 install is one of at least two pointer-install shapes in this interface (Trace
A and the adjacent `0x401BA994` store of `r2`/`r3`). The route-relevant question is not S2+8 any
more; it is whether the same dispatcher provides a **host-influenced composed indirect call**
through a different ID. That is the same method applied to the dispatcher's other store sites.

**Method (offline, bounded, ~1–2 h):** enumerate every store inside
`[0x4038DDB0,0x4038E204)` whose value derives from `r1`/`r2`/`r3` (the payload words), and for
each, resolve the destination (static structure field vs RAM pointer) and whether the
destination is ever loaded and `blx`/`bx`-called. Stop when every payload-derived pointer store
is classified as (a) static image constant, (b) host-influenced, or (c) runtime with a named
producer. **Stop condition:** if every payload-derived pointer store is a static image constant,
the composed-indirect-call primitive does not exist in this dispatcher and the residual is only
the non-direct producers (N6/A9).

**Smaller, prior step if the lead prefers:** have the independent validator re-derive §5.1 A5
(`ldr r1,[r3]` with `r3 = sp+0x24`) and m1–m5; that is the only link that changes T192-C6's
interpretation, and it is 10 instructions.

---

## 11. Reproduction

```sh
python3 scripts/disassembly/t195_id200_producer_sweep.py            # 30 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t195_id200_producer_sweep.py --markdown # the §4 table
python3 scripts/disassembly/t195_id200_producer_sweep.py --dump     # ID/payload provenance
```

The script re-hashes the slice and the index before the first query, writes nothing, and uses
read-only access. Two runs are byte-identical. It prints the census, the indirect-target
negatives, the per-site table, the reaching definitions for any runtime value, the ID-`0x200`
trace, and every control.

---

## 12. Explicit non-claims

This report does not establish runtime execution of the producer, the dispatcher, the `blx`
sites or `FUN_405e6688`; does not prove that S2+8 holds `0x405E6688` on a device (only what the
instruction stream writes under the PROVISIONAL mapping); does not prove the role of any
function; does not exhaust indirect callers, other cores, or other images; and says nothing
about the UPD, Linux or other images. No canonical grade is changed here.

---

## 13. Validator focus

1. Recompute the slot arithmetic: `0x4038DDB0`/`0x4038DDB4` register lists (4 and 8 registers),
   `sp2 = sp0-0x30`, `[sp,#0x20] = sp0-0x10` = caller r0, `sp+0x24 = sp0-0xC` = caller r1.
2. Confirm `0x4038E0E0 = ldr r1,[r3]` loads the **slot content** and `0x4038E0E8 = str r1,[r2,#8]`
   stores it; confirm `r3` is not rewritten on the `0x200` path.
3. Re-derive the producer: `0x405E67BC ldr r1,[pc,#0x14]` → pool `0x405E67D8 = 0x405E6688`;
   `0x405E67C8 mov r0,#0x200`; `0x405E67CC bl`.
4. Re-run the 53-site census and spot-check ≥10 sites' `r0` against raw MOV/MOVW fields; check
   the two multi-def sites (`0x405235B0`, `0x405E2D84`) both pass `0x300`.
5. Confirm `0x4038E0E0` is the target of exactly one B/BL in the slice (`0x4038DE40`) and that
   the dispatcher has no indirect transfer except `bx lr` at `0x4038E200`.
6. Check the scoping of N1–N7, and that the verdict is stated as scoped to direct sites with the
   indirect/other-core/other-image residual left open.
