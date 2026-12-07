# T-356 Part A — trampoline live-only hazards, byte by byte (XHF-590)

**Status: OFFLINE, read-only, NO CAMERA. No fix work.** Covers owner Q3 +
the mechanism-side predictions for T-357a/b only. Span ownership (Q1) and
the #0 caller/timing census (Q2) are Part B.

**Record:** stage 1 (verify-only, no patch) survived minutes; stage 2
(one patch at census-cold #0 `0x4043B580`, loop-free handler) — reply
arrived, status=1, hook restored+verified, camera alive answering window
ops — then the identical wedge (LED solid, switch dead, battery pull)
~1 minute later, USB mode throughout, no unplug. Counter read `seed+1`
(one payload invocation — the payload self-restores the hook, so the
second AllocNode call bypasses it; the T-350 gates' seed+2 model assumed
host-restored hooks and is superseded for self-restoring payloads).
Fault is post-install, in patched-sink execution. T-353's attribution
(hot sinks + loop) is **falsified as the sole cause**.

**Artifacts:** trampoline `69d9ea0e…`, stage-2 install `d9dab854…`,
handler/install sources `scripts/patches/t354_handler.s` /
`t354_install.s`, manifest stub words below.

Grades: **CONFIRMED-safe** / **HAZARD** / **UNKNOWN**.

---

## 1. Displaced first word and its replay — CONFIRMED-safe

Sink #0 stub at `0x40E4E900` (manifest `stub_va`), bytes from
`build/payloads/t354_trampoline_placement.bin`:

```
0x40E4E900  E3A0C000  mov ip, #0          ; sinkID
0x40E4E904  EA000025  b   0x40E4E9A0      ; handler
0x40E4E908  E92D4070  push {r4,r5,r6,lr}  ; DISPLACED original word, verbatim
0x40E4E90C  EAD7B31C  b   0x4043B584      ; sink+4
```

The displaced word executes **in the stub at `0x40E4E908`**, not at
sink+4. `E92D4070` is a stack push: not PC-relative, not
register-relative to PC, no flags read. Handler `pop {r0-r3,ip,lr}`
restores `sp`/`lr`/args before `bx ip` to the displaced word, so the
push writes the caller's `lr` at the caller's `sp` exactly as stock.
No subtlety exists in this replay; the S4 patched-vs-stock emulation
(T-354 gates) ran this exact sequence per sink. **Byte citation:**
stub words above; sink first word `0xE92D4070` from the slice at
`0x4043B580`.

## 2. `b sink+4` — CONFIRMED-safe

Word `EAD7B31C` at `0x40E4E90C`: imm24 = `-0x281B` → target
`0x40E4E90C+8-0xA06C = 0x4043B584` ✓ (recomputed from the built bytes).
Pure PC-relative branch, no pool/literal — live VA is the identity
mapping the builder used, so the live target equals the emulated one.
Fetch of the target was published ( §7). **CONFIRMED-safe.**

## 3. Handler CPSR save/mask/restore — CONFIRMED-safe (fault-free window)

Masked window (handler.s): `mrs r3,cpsr; push {r3}; cpsid if` …
`ldr count; cmp; bhs; add; str count` … `pop {r3}; msr cpsr_c,r3`.
The only memory accesses inside the window are one load + one store to
the **fixed** count word `0x40E4EB74` (literal-loaded, Normal WB-WA,
aligned) — **no faulting access exists in the window**, so the
"fault while masked leaves IRQs off" path is unreachable. Restore
writes the control field (I/F + mode) from the saved value; flags are
caller-clobbered per AAPCS and the displaced+following instructions
set flags before any conditional use (stop-point analysis in T-354
gates). The full-system hang cannot come from this window without an
unmaskable exception source, for which no held evidence exists.

## 4. CNTPCT read in the caller's mode — HAZARD (conditional, unrefuted)

Handler word at handler+76: **`EC532F0E` `mrrc p15,0,r2,r3,c14`** —
this is the CNTPCT_EL0 read (same encoding family as the firmware's
own `EC515F0E` @`0x4000CD18`). Prior payloads ran this from the VFS
hook context (CPSR `0x6000001F`, System mode, PL1 — always permitted).
**The trampoline runs in the draw task's context, which may differ.**
CNTPCT_EL0 from **PL0** requires `CNTKCTL_EL1.PL0CTEN=1`; if the draw
task runs USR/PL0 with PL0CTEN=0, the MRRC raises **Undefined
Instruction** on the first sink hit. Held evidence cannot decide either
input: the draw task's CPSR mode is UNKNOWN (ThreadX tasks usually run
USR, but this firmware's System-mode hook context shows the port may
run tasks at PL1 — no held task-CPSR capture exists), and `CNTKCTL`
was never read in held captures. **Grade: HAZARD** — conditional on
(PL0 caller ∧ PL0CTEN=0), zero refuting evidence, fits the stage-2
timing exactly (wedged ~1 min after install, i.e. on a later sink hit,
not during install). Emulator assumption exposed: gates returned a
fake CNTPCT unconditionally in whatever mode the test set up (PL1-like);
a PL0 caller was never emulated.

## 5. Stack in the caller's context — alignment CONFIRMED-safe; overflow UNKNOWN

Handler frame = 28 B (`push {r0-r3,ip,lr}` 24 B + CPSR save 4 B); stub
adds 0; the displaced push is stock. Word accesses only (no LDRD/SIMD),
so 4-byte alignment suffices; `pop` restores `sp` exactly, so the
displaced push sees the caller's original `sp`. Overflow: the added
28 B on the caller task's stack — task stack sizes are UNKNOWN (no
held evidence; T-353a). A shallow-stack draw task overflowing by
28 B is neither supported nor excluded. **Alignment CONFIRMED-safe;
overflow UNKNOWN.** Emulator assumed a large fake stack.

## 6. Slot garbage-non-null — PROVISIONAL safe-live (fault needs an unevidenced wild write)

Handler: `ldr r2,[slot]`; `cmp #0; beq` (null → packed=0, no deref);
else `ldrh [r2,#6]`, `ldrh [r2,#0x5E]`. Null is handled. A
**garbage-non-null** pointer faults on the first `ldrh` (data abort in
the draw task). Live stage-2 state: `*(0x40E0F51C)` is the PB
EXIF-info pointer, written only by the playback parsers
(`FUN_4055D75C`/`PB_VideoParse`) storing struct pointers. In USB mode
with no playback open, the realistic values are null (safe) or a
**stale-but-mapped** struct pointer (reads stale fields — wrong log
values, no fault). An *unmapped* wild pointer needs a wild write to
the slot, for which no held writer exists. **Grade: PROVISIONAL
safe-live** (stale-mapped is the evidenced case; wild-unmapped is
unevidenced). Distinguishes from H4 in telemetry by fault position
(§8).

## 7. Publish of the patched word — CONFIRMED-safe

Payload: per-sink `DCCMVAU` (Rt = sink VA; `0x4043B580` is 64-byte
aligned, so the line is exactly `[0x4043B580,0x4043B5C0)`) then one
`ICIALLU`+`DSB`+`ISB` after all patches. Trampoline code was already
published by the merged-gadget pop (`DCCSW`+`ICIALLU`) before
patching, and the payload's `ICIALLU` re-invalidates all I-lines
including trampoline lines, so the first post-install fetch of stub,
handler, displaced word, and `b sink+4` all miss and fetch published
bytes. CPU1 I-cache staleness needs CPU1 to fetch the ThreadX VA —
unevidenced (Linux maps its own views). Prior payloads executed after
the identical recipe. **CONFIRMED-safe** (the recipe + alignment +
precedent; a publish failure here would also be silent no-log, not a
wedge — see §8).

## 8. Predictions for T-357a (identical-word) / T-357b (stage-2 telemetry replay)

357a writes sink #0's first word **with its own original value**
(code+publish path identical, no branch, handler never runs).
357b replays stage 2 with **read-only polling** of count/record during
USB mode (pre-log vs post-log discrimination).

| Hazard | 357a prediction | 357b prediction |
|---|---|---|
| **H1 displaced replay** | **CLEARS** (no stub execution) | **WEDGES**, count=0 (fault before claim) |
| **H2 `b sink+4`** | **CLEARS** (no B executed) | **WEDGES**, count=0. H1/H2 give identical 357a/b predictions — this pair does not discriminate H1 vs H2 |
| **H3 CPSR window** | **CLEARS** (handler never runs) | Wedge only via the exotic unmaskable path (proved fault-free window ⇒ predicts **CLEARS**; a 357b wedge refutes the fault-free proof) |
| **H4 CNTPCT mode** | **CLEARS** (MRRC never executes) | **WEDGES, count>0 partial record** (claim `str` precedes MRRC: count=1, W0 stored, W1/W2 time + later words sentinel) — the pre-log/post-log signature |
| **H5 stack overflow** | **CLEARS** (no extra stack) | **WEDGES, count=0** (fault on handler push, before claim) — distinguishes H5 from H4 via count |
| **H6 slot garbage** | **CLEARS** (slot never read) | **WEDGES, count=1, W0–W4 complete, W5 sentinel** (fault on `ldrh` after STM) — distinct partial pattern; conditional on an unmapped pointer (unevidenced ⇒ low prior) |
| **H7 publish** | **CLEARS even if publish is broken** (identical bytes mask staleness: stale fetch returns the same original word) | Publish failure predicts **CLEARS with NO log** (stale I-fetch returns original push, trampoline never runs, count=0, camera responsive) — **not** a wedge. A 357b wedge refutes H7 as the wedge cause |

Reading the pair: 357a wedging implicates the write+publish *mechanism*
itself (H7-class or a payload store fault), since no trampoline code
executes. 357a clearing + 357b wedging implicates trampoline
*execution* (H1/H2/H4/H5/H6), and the 357b telemetry partial-record
pattern plus count separates H4 (count>0 partial) from H5/H1/H2
(count=0) and H6 (count=1, W5 sentinel). 357a clearing + 357b clear
with no log implicates H7 (silent stale fetch).

*No camera, no live work, no fix work. The lead integrates the full
hypothesis×round×outcome table with Part B.*
