# T-353 Part A — payload-side differential review of the T-351 wedge (XHF-587)

**Status: OFFLINE, read-only, NO CAMERA. No redesign.** Part A covers H-a,
H-d, and the payload-side unmodeled only. H-b/H-c (generic-filter caller
census, hot-sink reachability) are Part B (disassembly-analyst) and are
**not** ranked here beyond what Part A needs for timing.

**Record:** T-351 round log `research/captures/t351-sink-logger-round-2026-12-07.log`
(SHA-256 `c12fa9cb…`), lines 14–15: `ARM 0x124A <- 0x40e4ef10: PASS`, then
the install `0x1008` trigger raised `USBTimeoutError` (no reply) and the
camera wedged (LED solid, switch dead, battery pull, recovered to stock —
RAM-only, owner-confirmed). **Fault location UNKNOWN** between install
execution and the first post-install sink hits (owner correction on the
record). T-352 gates emulated code paths to completion; emulators always
succeed STREX and do not model the live fault environment — this review
is that differential.

**Artifacts relied on (SHAs):** handler `scripts/patches/t350_handler.s`
`213b30b6…`; install `scripts/patches/t350_install.s` `56c481ed…`
(fixed index-0 payload, `6c4a3df3…` image); manifest `d54e3127…`;
T-218 `7d8da4e9…`; T-226 `e0d2630d…`; gates `scripts/patches/t350_gates.py`
(post-fix, 203/203).

Grades: **CONFIRMED** = byte/architecture-grounded; **PROVISIONAL** =
reasoned from held evidence, not measured; **UNKNOWN** = held evidence
cannot decide.

---

## H-a — the atomic claim (ranked FIRST per the owner's direction)

### H-a1. The loop is unbounded — CONFIRMED (bytes)

`t350_handler.s` lines 47–54:

```
claim_loop:
    ldrex r3, [ip]
    cmp r3, #12
    bhs done_label
    add r0, r3, #1
    strex r1, r0, [ip]
    cmp r1, #0
    bne claim_loop
```

There is **no retry counter, no bound, no escape** — a STREX failure
(`r1 != 0`) branches back unconditionally. If STREX fails persistently,
the handler spins forever on the calling task's core with IRQs **enabled**
(the handler removed the `cpsid` the T-350 draft had; final handler has
no CPSR save/mask at all — handler.s contains no `cpsid`/`msr`). A
spinning higher-priority UI task starves the USB task (ThreadX
preemptive scheduling), so no reply is ever transmitted: the observed
signature (trigger timeout, LED/switch dead) is exactly this shape.
**Grade: CONFIRMED as a design flaw.**

### H-a2. The region's memory type — PROVISIONAL Normal (architectural)

Descriptor (STEP 0, re-derived): `(0x40E<<20)|0x15406`, TEX[14:12]=`101`,
C=0, B=1, S=1, AP=001, XN=0. Measured `SCTLR=0x20C5187D` has **TRE=0**.
Per DDI0406C B3.8.2 (T-226's research, PASS verdict): with TRE=0, TEX
remap is disabled and TEX/C/B are interpreted **directly**; PRRR/NMRR
are inputs only in the TRE=1 scheme (B3.8.3). Table B3-10 row
TEX=101/C=0/B=1 ⇒ **Normal memory, Inner+Outer Write-Back/Write-Allocate,
Shareable** (`1BB`). T-218 §4's "routes through PRRR/NMRR" wording is the
pre-T-226 statement and is superseded on the architectural point;
T-226's correction stands. **What it CANNOT be (architecturally, under
TRE=0 direct):** Device/Strongly-ordered — no Device encoding in Table
B3-10 has TEX=101/C=0/B=1. **Residual UNKNOWN:** DDI0406C B4 (PRRR
architectural status) allows an *implementation-defined* mechanism to
give PRRR/NMRR effect with TRE=0, and no held image programs CPU0's
PRRR/NMRR (values = reset/unknown). No held evidence shows such a
mechanism was invoked on this core; prior payloads executed reliably
from this same section for many rounds (Device execution would be
architecturally unpredictable — circumstantial, not a proof). **Grade:
PROVISIONAL Normal WB/WA Shareable; Device architecturally excluded;
implementation-override UNKNOWN.**

### H-a3. Can STREX fail persistently on this type/core? — UNKNOWN

Cortex-A7 (MIDR `0x410FC075`, r0p5; MPIDR `0x80000000` = MP-Extension
format, SMP=1 — T-289) exclusive semantics per DDI0406C §A5.2 /
Cortex-A7 TRM: LDREX arms the local/global exclusive monitor for the
Normal Shareable address; STREX succeeds iff the monitor still holds
that address. The monitor is cleared by CLREX, by an exception return,
and by another observer's access to the monitored address. In our
handler, between LDREX and STREX there are only `cmp`/`bhs`/`add`
(no memory access), so **local self-clearing is impossible**. Persistent
failure therefore needs a clearing agent on *every* retry:
- **Interrupt/exception-return clearing:** handler runs with IRQs
  enabled. An IRQ landing in the 4-instruction LDREX→STREX window
  clears the monitor on ERET and fails that attempt. This gives
  *occasional* retries (probability per attempt ≈ window/IRQ-period),
  not infinity, unless IRQs are continuous in that window. The live
  USB-mode IRQ rate during the trigger is UNKNOWN (no held capture).
- **Cross-core contention:** needs CPU1 (Linux/AMP) to access the exact
  count word `0x40E4EB74` between LDREX and STREX. No held evidence
  shows Linux touching the ThreadX window word; the window is ThreadX
  RAM. A background DMA hitting that exact word repeatedly is likewise
  unevidenced.
- **Device-type exclusives (unpredictable/always-fail):** excluded
  architecturally per H-a2; only reachable via the UNKNOWN
  implementation-override path.

**Grade: persistent-failure mechanism UNKNOWN.** The unbounded loop is
real; a reason it would loop *forever* (rather than retry a few times)
has not been identified from held evidence. H-a as wedge cause is
therefore **PROVISIONAL at best** — it is ranked first because it is the
only unbounded loop on the payload side and the owner's prime suspect,
not because persistence is proven. The T-352 gates' re-entrancy test
forced exactly one STREX failure and proved the retry succeeds — it
cannot prove anything about the live failure rate.

## H-d — the install payload itself

Sequence (install.s, bytes): counter guard → CPSR save + `cpsid if` →
14-iteration verify loop (sink reads vs stub displaced) → patch loop
(`STR` B + per-line `DCCMVAU`) → `ICIALLU`+`DSB`+`ISB` → hook restore
(index 0, fixed) + verify → status=1 → CPSR restore → `ldr pc,=worker`.
Round log: arm PASS (line 14, dword3 fresh `0x40e4f3f8`), trigger issued,
reply never arrived (lines 15–44 traceback).

- **Counter guard:** log line 13 SEeded PASS (readback), so the live
  counter was the seed; first invocation must act, second must no-op.
  No live evidence distinguishes which invocation wedged. **UNKNOWN.**
- **CPSR save/mask/restore:** `mrs r3,apsr` / `cpsid if` / `msr cpsr_c`.
  Hook context CPSR was measured `0x6000001F` (System, I/F clear) in
  prior rounds (T-289); install relies on it without checking. If the
  live mode differed, mask/restore semantics differ. No held reason to
  expect a difference (same AllocNode hook context as prior successful
  rounds). **PROVISIONAL safe.**
- **Verify loop (14 sink reads):** all sink VAs are in `0x40x` sections
  carrying the STEP-0 PL1-RW descriptor; reads are aligned word loads.
  Emulator modelled the same loads from stock words. No held reason a
  live read would fault where the emulator's did not. **PROVISIONAL safe.**
- **Patch stores + DCCMVAU + ICIALLU:** `STR` to PL1-RW aligned sink
  words; per-line `DCCMVAU` (Rt = sink VA, VIPT MVA — correct form);
  `ICIALLU`+barriers is the firmware's own merged-gadget recipe
  (`0x40002740`) and prior payloads executed after it. The emulator
  recorded the MCR addresses but modelled caches as NOPs — a cache
  *effect* divergence (stale I-fetch of a patched B) would manifest as
  executing stock code (benign), not a wedge. **PROVISIONAL safe.**
- **Hook restore (index 0, fixed):** live slot state per log line 14 was
  armed `[INST,0,0,dword3-fresh]`; payload checks `[0]==INST`, stores
  worker, verifies. Emulator (post-fix) matches this shape. A mismatch
  would refuse (`0xE0`), not wedge — refusal path sets status, restores
  CPSR, tail-calls. **PROVISIONAL safe (refusal, not wedge).**
- **Tail-call:** `ldr pc,=0x4005B8C4` with `r0/r1` restored from the
  per-invocation save words, `r4–r11`/`sp`/`lr` untouched by the payload
  (static scan + emulation). Same shape as every prior successful
  payload. **PROVISIONAL safe.**
- **Overall H-d as wedge cause: UNKNOWN.** No install step is identified
  that must fault live where the emulator succeeded; the log is equally
  consistent with install-completes-then-hot-sink-wedge (owner
  correction). H-d cannot be confirmed or refuted from held offline
  evidence alone.

## The publish-before-patch interaction (asked)

Order per driver: merged-gadget pop (publishes trampolines) → install
pop (patches sinks). Precise hazard statement: a sink hit **before** the
patch loop runs original code (safe); a sink hit **during** the patch
loop on CPU0 is precluded — the install runs with IRQs masked (`cpsid
if` from guard-exit to CPSR restore) in the USB task's context on a
single core, so no other CPU0 task/IRQ can interleave into the loop,
and CPU1 (Linux) does not call ThreadX sinks. A patched sink hit
**after** CPSR restore runs fully published stub+handler code (publish
preceded patching, and the install's own `ICIALLU` re-publishes after
patching). The residual mid-install hazard is therefore **not** a
half-installed stub set; it is only an unmaskable exception (none is
held) or a CPU1/DMA touch of sink code (none is held). **Grade:
PROVISIONAL no mid-install hazard.** The real exposure window is
**after** install returns (IRQs unmasked, reply still in flight) —
that is H-c's territory (Part B), not the patch loop's.

## Payload-side unmodeled (gates emulator assumptions, enumerated)

`t350_gates.py`'s emulator models: single core; flat dict memory (every
load/store succeeds); STREX succeeds unless one failure is forced;
CNTPCT as a fake incrementing counter; cache MCRs as address-recording
NOPs; CPSR as one word; sink functions only to their first outside
branch; stack as a large fake region. It does **not** model:
1. **Persistent STREX failure / monitor clearing** (H-a3) — by design
   (forced single failure only).
2. **Stack depth:** trampoline+handler push 48 B plus the sink frame
   (largest included sink frame ≈ `sub sp,#0xF4` + push ≈ 280 B) on a
   caller task's stack. Task stack sizes are **UNKNOWN** (no held
   evidence); a shallow-stack task overflowing by ~330 B is neither
   supported nor excluded. **UNKNOWN.**
3. **Finding F69 watchdog:** the camera *stayed* wedged (no reset).
   F69 (XHF-328) is a boot-armed software watchdog whose watched
   context is not established from held bytes for the UI/USB tasks in
   this round. Staying wedged tells us only that *whatever* hung was
   not reset by *whatever* F69 watches — it does not localize the hang
   to install vs hot sink, and it does not confirm the hung task was
   spinning (a deadlock on a held resource looks identical from
   outside). **UNKNOWN implication; do not over-read.**
4. **Cross-task re-entrancy without a working exclusive:** two tasks
   (or task+IRQ) claiming concurrently with a failed exclusive would
   overwrite each other's record (corruption, not wedge) if the loop
   exited; with the loop present, contention gives retries, not
   corruption. The emulator never ran two instances against one
   monitor. **PROVISIONAL corruption-not-wedge; concurrency unmodeled.**
5. **Live pointer validity:** slot struct and generic path strings are
   read at runtime pointers. Slot-null is handled (packed=0); slot
   *garbage-non-null* (corrupted struct pointer) would fault on
   `ldrh` — the emulator always supplied a valid fake struct. **UNKNOWN.**
6. **IRQ timing/rates, USB DMA, CPU1 activity:** entirely unmodeled.

## Ranking (Part A only; lead integrates with Part B)

1. **H-a (unbounded exclusive loop)** — CONFIRMED flaw, UNKNOWN
   persistence mechanism. Ranked first per the owner's direction and as
   the only payload-side infinite loop; the wedge needs a persistent
   clearing agent that held evidence has not identified.
2. **H-d/post-install exposure (install-completes → hot sink fires
   before the reply)** — H-d itself grades UNKNOWN with no must-fault
   step; the timing window is real (IRQs unmasked, reply in flight,
   UI task preemptible) but which sink fired is Part B's census
   (H-c), not Part A's to rank.

The single live step discriminating these two (for the lead's
integration): a **verify-only install** (payload stores nothing, patches
no sink, still restores the hook and sets status) makes install-vs-hot
sink observable — if a verify-only round still wedges at the trigger,
the install path itself is implicated; if it completes, the wedge needs
patched sinks live. (Which pair this discriminates is the lead's call
with Part B in hand.)
