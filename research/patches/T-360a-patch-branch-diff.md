# T-360 Part A — patch-branch byte-level diff + m2s check (XHF-593)

**Status: OFFLINE, read-only, NO CAMERA. No fix work, no T-361 builds.**
Part A covers the payload-side patch-branch write census (Q1), the m2s
check against the host contract (Q2, Part A's half — the host
consumption census itself is Part B), and the menu hypotheses with
T-361 predictions (Q3). The lead integrates the intersection.

**Record (S75 corrections):** cause UNKNOWN between (i) the
code-address store itself (`STR` + by-MVA `DCCMVAU`/`ICIALLU` to
`0x4043B580`) and (ii) patch-branch host-state corruption (m2s class:
clobbered state consumed by the AllocNode host *after* the hook
returned — delayed fault at the consumer's timing, fitting variable
wedge times 1/~5/<7 min). Stage 1 (no patch branch) clean with no
recorded duration; every wedged round took the patch branch.

**Artifacts diffed (byte-level):** stage-1 verify-only
`t354_install_stage1.bin` (`8bc80235…`, 420 B) vs stage-2 branch
`t354_install_stage2.bin` (`d9dab854…`, 376 B) vs 357a identical-word
`t357_install_357a.bin` (`0008fb05…`, 408 B). Same template
(`t354_install.s` + report loop for stage 1); the 44 B length delta is
exactly the 11-word report loop, which shifts every literal-pool
offset after it (word-level diff confirms: differing words are pool
offsets + the report-loop/patch-loop regions only — no scaffolding
instruction differs in opcode).

## 1. The patch path's complete write set (entry → tail-call)

Instructions **only the patch branch executes** (stage 1's patch loop
has count 0: `cmp r3,#0; bhs` exits immediately — the body below never
runs there; stage 2/357a run it once for sink #0):

**Stage 2 (B-word store), one iteration at `0x40E4EF8C…`:**

| Instr | Reg writes | Stack | Memory/CP15 |
|---|---|---|---|
| `cmp r3,#1; bhs` / `b ploop` | flags only (×2) | — | — |
| `ldr ip,[r0],#4` | `ip`=sink VA, `r0`+=4 (table ptr) | — | read table |
| `sub r1,r2,ip; sub r1,#8; lsr r1,#2; orr r1,#0xEA000000` | `r1`=B word | — | — |
| **`str r1,[ip]`** | — | — | **WRITE sink first word `[0x4043B580]`** |
| **`mcr p15,0,ip,c7,c11,1` (DCCMVAU)** | — (MCR Rt is source-only architecturally) | — | **D-line `[0x4043B580,0x4043B5C0)` cleaned to PoU** (writeback of the patched word — intended) |
| `add r2,#16; add r3,#1` | `r2` (stub ptr), `r3` (counter) | — | — |

**357a (identical-word store):** identical except the value computation
is `ldr r1,[r2,#8]` (r1 = stub displaced word = `0xE92D4070`); the
`str`/`mcr`/loop writes are the same set.

**Common scaffolding (all stages, NOT patch-only — for completeness):**
prologue `str r0/r1`→DATA save words + counter `str` at `BUF+16` +
`mrs/str` CPSR→DATA+8 (all memory writes, all stages); verify loop
(reads only); `ici_phase` `mov/mcr ICIALLU/dsb/isb` (runs in stage 1
too — **excluded from the patch-only set**); hook load/store/verify
(intended slot restore); status `str` at `BUF+12` (intended);
`msr cpsr_c` restore; exit reloads `r0/r1` from save words.
**Stack writes in the entire install payload: NONE** (zero
STMDB/LDMIA-with-sp words across all three binaries — scanned, not
assumed). Report-loop writes (buffer records) are stage-1-only and are
not in the patch path.

**Patch-only host-visible write set, reduced:** at the tail-call,
`r0/r1` are restored from the save words, `r4–r11`/`sp`/`lr` were never
written (static scan PASS), `r2/r3/ip` hold scratch values, CPSR
control field is restored. What remains patch-only and host-visible is
exactly: **(i) the sink word store, (ii) its D-line writeback** — both
intended — plus caller-saved scratch regs.

## 2. The m2s check

**What C-4 checked:** the static write-set scan (no code word writes
r4–r11/sp/lr) + emulation sentinels for r4–r11/sp/lr at the tail, born
of the m2s defect (payload wrote r4/r5; AllocNode consumed r4 after
the hook). **What it did NOT check:** memory writes beyond the sink
word, flags/CPSR-field coverage, CP15-op register semantics, and —
critically — *which* post-return state the host actually consumes
(the delayed-consumer set is Part B's census; no T-350/T-354 gate
enumerated it — gates assumed AAPCS sufficed).

**Candidate clobber list (Part A side):**
1. **Sink word store — intended, the only memory write.** Its consumer
   is the sink function itself on its next call (delayed by design —
   that *is* the logger). Wrong B/displaced content would fault there,
   but content is CONFIRMED correct (payload verify loop + capstone
   B-target recompute + emulation).
2. **DCCMVAU writeback of the patched line — intended publish.**
   No other dirty line for that VA exists (host code lines are clean).
3. **Loop regs r2/r3/ip at tail — AAPCS caller-saved scratch.**
   r0/r1 restored; r4–r11/sp/lr never written (C-4 scan covers these).
   Precedent: every prior memread payload used r0–r3/ip freely across
   many live rounds without a delayed-consumer fault. **If Part B finds
   the host consumes r2/r3/ip across the hook return, this entry
   promotes to HAZARD; on current held evidence it is scratch.**
4. **Flags (NZCVQ) at tail — NOT restored** (`msr cpsr_c` writes only
   the control field). AAPCS: flags are caller-clobbered across any
   call, so no compliant host consumes pre-call flags after the hook.
   Cannot be an m2s-class clobber by construction of AAPCS. **Safe.**
5. **CP15 ops' regs:** MCR Rt is source-only (DDI0406C — MCR reads Rt,
   writes the coprocessor); install has no MRRC. Emulator NOP modelling
   matched architecture here. **Safe.**
6. **ICIALLU system effect:** local (non-IS) I-cache invalidate; merged
   gadget precedent ran it repeatedly live. **Safe** (see §3b).

**Part A candidate list: ∅ beyond the intended sink word.** The
intersection with Part B's consumer set decides promotion; Part A
provides no register/stack/memory write beyond (intended sink word +
intended publish + scratch + intended status/hook words) for it to
intersect with.

## 3. Menu hypotheses (graded + T-361 predictions)

T-361 rounds: **S1-long** = verify-only install (no patch branch),
10-min watch. **W-target** = patch branch byte-identical except the
store+cache-ops target a harmless cited window address (same `0x40E`
section/descriptor class).

**(a) Code-section memory type (`0x15406`: TEX=101 C=0 B=1 S=1).**
PROVISIONAL **Normal WB/WA Shareable** architecturally (T-226 direct
reading, TRE=0; T-218 UNKNOWN stands only for the implementation-
override path); Device architecturally excluded. A store to Normal
WB/WA cannot fault; DCCMVAU to Normal is defined. *Predictions:*
S1-long **CLEAR**, W-target **WEDGE** (same-type store+cache ops) —
the pair separates type/store-class faults from execution faults.
**(b) By-MVA DCCMVAU + ICIALLU.** DCCMVAU-by-MVA to Normal is
architecturally defined and is the firmware's own code-range idiom
(`0x40002874`); ICIALLU (local) has repeated live precedent via the
merged gadget. *Predictions:* S1-long **CLEAR**, W-target **WEDGE**
(same form+type retained) — T-361's pair does **not** separate (a)
from (b); both live in "store/cache class". **PROVISIONAL safe** as a
fault mechanism (defined ops, firmware precedent, stage-2 payload
completed these ops live — status=1 was read back).
**(c) Dual-core/exclusivity.** Patch path contains **zero
LDREX/STREX** (scanned) and operates on Shareable Normal memory;
DCCMVAU/ICIALLU are local forms; CPU1 does not fetch the ThreadX VA.
*Predictions:* S1-long **CLEAR**, W-target **CLEAR** (no dual-core
state beyond a scratch store). **CONFIRMED-safe** as a mechanism.
**(d) Write-sequence hazards.** `STR→DCCMVAU` per sink then
`ICIALLU+DSB+ISB` is correct order except the missing DSB between the
last DCCMVAU and ICIALLU — worst case is a **stale I-fetch (silent
no-log), not a wedge**; `0x4043B580` is 64 B-aligned (line holds only
the sink head). *Predictions:* S1-long **CLEAR**, W-target **CLEAR**
(stale scratch fetch never executes). **PROVISIONAL safe** (wedge
mechanism refuted; stale-fetch risk noted, silent consequence).

**Clobber-class (ii) predictions** (lead integrates with Part B):
S1-long **CLEAR** (no patch branch, no clobber writes); W-target
**WEDGE iff the clobber rides the store/cache ops themselves;
CLEAR** if it rides sink-word content consumption (W-target's sink
runs stock). Part A's empty candidate list predicts the second —
pending Part B's consumer set.

*No camera, no live work, no fix work. The lead integrates Parts A+B
and pre-declares the T-361 prediction tables.*
