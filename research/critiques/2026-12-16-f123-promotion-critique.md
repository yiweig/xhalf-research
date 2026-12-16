# Plan-critic critique — Finding F123 promotion draft (the run-5/run-6 swap-payload wedge cause)

**Assignment:** adversarial review of the proposed Finding F123 promotion before it
reaches the canonical record. The lead answers each point in writing (accepted and
fixed, or rejected with the reason); unresolved points go to the owner with the
promotion. This document is the only output. Linear was read-only for this review;
no Linear, camera, or other-agent file was modified.

**Date:** 2026-12-16 (record horizon 2026-12-16 as posted). **Mode:** read-only;
no execution on camera, no extraction, no build, no Linear write. The T-441 / T-442 /
T-443 / T-444 verification suites were re-run read-only for ground truth (see below).

**Reviewed record (read in full, not trusted):**

- The proposed promotion as supplied in the assignment — title
  "Finding F123: the run-5/run-6 swap-payload wedge cause is the `lr`-clobber at the
  `0x4005B8C4` tail call — the static mechanism independently verified at two layers;
  the live differential: the `lr`-clean eighth sitting ran the same live-entry cycle
  6/6 clean (n=1, scoped); T-438's live-entry-restore correlate CONFOUNDED, the restore
  exonerated on this round/boot; the emulator `lr`-init blind spot closed by the
  mandatory `0x4005C6F0` sentinel gate" and the CONFIRMED body (1) mechanism +
  PROVISIONAL LED mapping + path-dependent clobber, (2) two-layer static evidence +
  blind spot + n=1 live differential under `OWNER-GO-T443-DRYRUN` (log @ `ff3bf68`),
  (3) causal scoping (n=1, not single-variable, attribution via P1's SBZ exoneration +
  complete mechanism), (4) cross-task check (T-438 CONFOUNDED/retired, Failure X124
  relation, F119 scope separation, T-437/T-440 approvals superseded, nothing BLOCKED).
  Line numbers below cite the underlying evidence reports, which the draft must survive.
- `research/disassembly/T-441-lr-clobber-verification.md` @ `747ebe5`
  (Claims 1–6 PASS; §5 per-payload `lr` census + abort paths; §8 LED/abort-class
  status; §11 unknowns + best experiment).
- `research/validation/T-442.md` @ `e966669`
  (Claim 1 PASS + §1.4 path scoping + §1.5 abort mechanisms + §1.6 blind spot +
  §3 SBZ hygiene INCONCLUSIVE-causal + §5 corrections 1–8).
- `research/patches/T-443-slice-lrclean-build.md` @ `5ba87e8`,
  `research/validation/T-443.md` @ `bf6058d` + delta @ `eb79e24`
  (file named T-443 but task T-444 = XHF-689; V1/V3/V4/V5/V6 PASS, V2 FAIL→PASS on delta;
  §9 final pin set; §1.5 VA-0 UNKNOWN; §6 prose corrections).
- Live record: `research/sessions/logs/t443-session-2026-12-16.log` @ `ff3bf68`,
  log-open @ `6de560b`, go request @ `5428cc2` + pins @ `9f0a2ce`, critic READY @ `e64ce62`.
- Linear board (filtered queries, team `XHF`, not a dump): route issue XHF-652 comments
  (HOLD `a0b04b73`, Option-1 decision `e29acfa3`, eighth GO `fb479f7b`,
  eighth COMPLETE digest `c9169c42`); Failure X124 = XHF-685;
  T-441 = XHF-686; T-442 = XHF-687; T-443 = XHF-688; T-444 = XHF-689;
  T-438 = XHF-682 (PROVISIONAL correlate); Finding F119 = XHF-608;
  Failure X123 = XHF-673 (distinct series). Orientation: Linear `Research state`
  document update 2026-12-16 (eighth sitting O-SEEN) + checkpoint 4
  (`research/checkpoints/2026-12-11-checkpoint-4.md`) for board conventions.
- Prior dispositions the draft must not re-litigate silently: T-438's PROVISIONAL
  correlate + V2 451 B correction, the T-437/T-440 eyes-open approvals, the F119 fence,
  the T-245 skeleton contract, T-442's co-defect grades (SBZ hygiene, driver/host
  defects), the leg-qualified readouts strategy chain (`a0fad0b` → `d55ef2d`, critic E1–E6).

**Ground-truth re-run (read-only, this review):**

- `.venv/bin/python3 scripts/disassembly/t441_lr_clobber.py` — PASS (154/154, exit 0),
  matching `747ebe5`'s reproduction record.
- `.venv/bin/python3 scripts/disassembly/t441_lr_clobber.py --self-test` — PASS
  (154/154 + 7/7 mutants caught, exit 0).
- `python3 tests/t442-lr-gate.py` — PASS (96 pass, 0 fail).
- `python3 tests/t442-driver-attacks.py` — PASS (36 pass, 0 fail).
- `python3 tests/t443-lr-sentinel.py` — PASS (64 pass, 0 fail).
- `python3 tests/t443-driver-attacks.py` — PASS (46 pass, 0 fail; the former intentional
  FAIL now green on the delta bytes).
- Commits `747ebe5` / `e966669` / `5ba87e8` / `bf6058d` / `bb98047` / `eb79e24` /
  `ff3bf68` verified in `git log`; subjects match their reported contents.
  No byte re-derivation was repeated (the validators' job, both PASS); this review
  tests whether the promotion asks the right question, rests on checked premises,
  and can survive its own grading.

---

## Verdict: PROCEED WITH CHANGES (EDITS REQUIRED — the narrow list E1–E7 below; no redesign, no new evidence, no re-validation needed)

The *mechanism* is genuinely CONFIRMED and independently verified at two layers; the
*live differential* is a real confound-free sample (6/6 clean, O-SEEN, RAM-only,
stock-after-power-cycle) that breaks the n=3 confound exactly as the pre-declared
leg-qualified readout said it would. The promotion should go through **without waiting**
for a second sitting. But the draft as written cannot be posted as-is: two defects are
**blocking** (the title + CONFIRMED label state the *causal* proposition as CONFIRMED
fact, while the record's own graded readout — plan, validation, log, digest, Research
state — grades that causal proposition *strongly supported at n=1, not single-variable*;
and the abort-class sentences state Prefetch/Data-Abort unconditionally while both
validations grade the classification *conditional on VA-0 unmapped, per-boot UNKNOWN*),
and the rest are should-fix precisions that are minutes of text. **No edit changes a
byte, an address, or a check count — every required edit is grading / scoping / wording —
so the lead can correct the promotion text and proceed in the same pass.** If E1/E2
were rejected, the verdict would flip to HOLD (a CONFIRMED-labelled finding whose
title and CONFIRMED core smuggle a PROVISIONAL/conditional proposition is the exact
F121-E1 / F122-E1 failure mode this gate exists to stop).

**The single most important fix:** retitle so that the CONFIRMED *scope* travels with
the causal claim in the title (E1). The body already hedges correctly (n=1, scoped,
not single-variable); the title states "wedge cause **is** the `lr`-clobber" under a
CONFIRMED label with only "(n=1, scoped)" for the differential — which will be quoted
as "F123 CONFIRMED the wedge cause is `lr`" within one cycle, exactly the
F120-retrospective F7 / F121-E1 / F122-E1 compression failure. Titles are what the
board shows, what diligence quotes, and what survives compression. A CONFIRMED finding
whose title states a *strongly-supported-at-n=1* causal proposition as fact will be
mis-cited as single-variable proof.

### Required edits (checklist for the lead)

- **E1 (blocking, F1):** Retitle with the CONFIRMED scope in the title itself.
  Qualify the live-causal clause as *strongly supported at n=1, scoped, not
  single-variable* in the title, and state in the body's first paragraph what
  CONFIRMED covers. Suggested shape (wording flexible; the scope tags are not):
  > *Finding F123: the run-5/run-6 swap-payload wedge mechanism is the `lr`-clobber
  > at the `0x4005B8C4` tail call (CONFIRMED at two static layers, T-441 @ `747ebe5` /
  > T-442 @ `e966669`; live-supported strongly at n=1, scoped, not single-variable —
  > the `lr`-clean eighth sitting ran the same live-entry cycle 6/6 clean, n=1 round/
  > boot; T-438's correlate CONFOUNDED, the restore exonerated on this round/boot only;
  > LED mapping PROVISIONAL; abort-class conditional on VA-0 unmapped; the emulator
  > blind spot closed by the mandatory `0x4005C6F0` sentinel gate).*
  If the board prefers shorter titles, the minimum that passes is to append
  "(causal sufficiency strongly supported at n=1, scoped, not single-variable)"
  and replace "is the `lr`-clobber" with "mechanism is the `lr`-clobber" or
  "is mechanistically explained by the `lr`-clobber". Do not leave the qualification
  only in the body.
- **E2 (blocking, F2):** Carry the abort-class conditionals everywhere the abort
  classes are named. Replace "→ the Prefetch-Abort class" / "→ the Data-Abort class"
  with the conditional form: "→ `pc = 0x0000000A` fetch in the VA-0 page →
  **Prefetch-Abort path conditional on VA-0 unmapped** (recorded stock `L1[0]==0`;
  per-boot 2026-12-16 `L1[0]` UNKNOWN — T-441 §8) / payload re-entry
  `ldr r2,[r3=0]` → **Data-Abort path conditional on the same VA-0 state and the
  4-aligned-node `r3==0` case** (T-441 §4; T-442 §1.5; T-444 §1.5/§7.iv)".
  Add one sentence to the CONFIRMED core: "The register/instruction mechanisms
  (`pop pc = 0x0A`; re-entry `ldr` at `r3=0`) and the tail-consumption are CONFIRMED;
  the *classification* as Prefetch- vs Data-Abort is CONFIRMED *conditional* on the
  VA-0 state above — the abort handler was never observed (no console capture)."
- **E3 (should-fix, F3):** Narrow the SBZ-exoneration sentence. Replace "P1's
  exoneration of the SBZ encodings" with "P1's exoneration of the **DSB** SBZ
  encodings (`Rt≠15` DSBs executed live, P1 completed); **ISB SBZ not directly
  exonerated** (P1 executed ICIALLUIS `c7,c1,0`, never ISB — T-442 §3.2/§3.3
  'for DSB at least'). The attribution rests on the DSB exoneration + the SoC
  Rt-ignored behaviour the record observes + the complete `lr` mechanism; SBZ
  remains *hygiene, not a demonstrated wedge mechanism* (T-442 §3.3/§5.6) and
  must not be listed among wedge causes." Enumerate "maint re-encodings" in the
  same sentence (see F3): the `adr+b` → `bl/bx` + save-slot reshape is the `lr`
  fix itself, not an independent confounder; if counted as one, name it.
- **E4 (should-fix, F4):** Carry the path scope in the title and/or in the first
  sentence of the CONFIRMED core. The clobber is **acting-paths-only** (intended/main
  + memcmp-fail); counter-guard / early pre-check refusals exit clean with
  `lr == 0x4005C6F0` in *all* payloads (T-442 §1.4). Add "(acting paths; early
  refusals clean)" to the title's tail-call clause or as the second sentence of the
  body. Do not put "every wedging payload leaves `lr` non-restored" in the body
  without the scope in the same sentence.
- **E5 (should-fix, F5):** Complete the cross-task consistency paragraph (see F5 for
  the full list). In particular: F119 fence regions + hit→hang UNKNOWN (XHF-608);
  X124 stands (F123 adds the live differential, does not retire X124); T-438
  retirement scoped to run-5/run-6 as *explanation* only; T-437/T-440 *binaries*
  superseded (must never run live), S6a structure + Rev-2 fixes *carried* into
  T-443; T-439/Option-2 status; co-defects as separate hygiene/host defects
  (not wedge causes, fixed in T-443/T-444); T-245 skeleton stands; sitting-2
  firewall; T-444 citation + full hashes for the lr-clean premise; clarify
  "nothing BLOCKED" means no Linear BLOCKED status, not that sitting 2 is licensed.
- **E6 (should-fix, F6):** Precision the live differential. Replace "same live-entry
  cycle" / "with only the `lr` defect removed" with the scoped form: "the same
  cycle *shape* (remap → write → restore + maintenance, per copy S1/S2 → VERIFY)
  at the eighth sitting's scan-derived PAs (`0x7CF31000` / `0x7F79633E` this boot,
  same L1 sections, offsets differ from run-5/6 `0x7CF34000`); payload `lr`-clean
  + SBZ/maint hygiene; host driver/wrapper Rev-2 fixes rode along (host-side,
  not wedge-relevant — T-444 V2)". Do not read "only" as single-variable.
- **E7 (note, F7):** Number / series hygiene. Confirm F123 free (see F7) and use
  "Finding F123" / "Failure X124" / "Failure X123" fully qualified on first
  mention; never bare "F123"/"X123" where both series exist. Log the dedupe.

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. **Blocking** =
must be fixed before the issue is created. **Should-fix** = fix in the same edit
or state explicitly why not. **Note** = bookkeeping / residual that does not block.

### F1 (blocking) — The title + CONFIRMED label state the causal proposition as fact; the record grades causal sufficiency *strongly supported at n=1, not single-variable*

**Evidence.**

- The record's own graded readout for the completed slice leg is *unanimous* and
  deliberately capped: build report §5 ("not a single-variable experiment … the `lr`
  hypothesis *strongly supported* as the wedge cause; … exonerated … scoped: one
  round, one boot, n=1"); T-444 V6 (§5, §8) ("not single-variable; attribution via
  P1's SBZ exoneration + the complete `lr` mechanism; exoneration scoped one
  round/one boot, n=1"); the eighth-sitting log header (lines 22–23: "the `lr`
  hypothesis *strongly supported at n=1, honestly not single-variable*; the n=3
  confound broken, scoped round/boot n=1"); commit `ff3bf68` ("n=1, scoped: not
  single-variable, the attribution resting on P1's SBZ exoneration + the complete
  `lr` mechanism"); the XHF-652 COMPLETE digest `c9169c42` ("STRONGLY SUPPORTED as
  the wedge cause (n=1; honestly not single-variable …)"); the Research state update
  2026-12-16 ("strongly supported as the wedge cause", "exonerated on this
  round/boot (n=1, scoped)"). *Strongly supported* is the record's ceiling for the
  causal-sufficiency proposition.
- The draft's CONFIRMED body (§3: "the causal scoping held: n=1; not single-variable;
  the attribution rests on P1's exoneration + the complete mechanism") *quotes* that
  ceiling faithfully. The draft's title and label then lift it: "the run-5/run-6
  swap-payload wedge cause **is** the `lr`-clobber" under **CONFIRMED**. The title
  carries "(n=1, scoped)" for the *differential* but not "not single-variable" and
  not "strongly supported" for the *cause*. A reader skimming the title (the only
  text that travels — F120/F121/F122 precedent) retains "F123 CONFIRMED the cause
  is `lr`", i.e. single-variable proof, which the record explicitly disclaims.
- The CONFIRMED label itself is *applicable* to this finding — F118 (CONFIRMED with
  a PROVISIONAL root-cause subgrade), F121 (CONFIRMED map / PROVISIONAL attribution),
  F122 (CONFIRMED mechanism / bounded census / Explicitly-OUT window) all carry
  `finding` + `CONFIRMED` with sub-grades — **provided** the body states the coverage
  in its first paragraph so the label cannot leak onto the sub-grade. The draft's
  body *does* state the coverage (§3); the title *undoes* it (F121-E1 verbatim).
  The gap between *mechanism CONFIRMED* (T-441/T-442, bytes + mutants, two independent
  layers) and *sufficiency strongly supported at n=1* (one non-single-variable
  differential) is exactly the gap F121-E1 polices.

**Why it matters.** This is the promotion's only load-bearing mis-entry: the canonical
finding's *headline* overclaims its *body*. Every downstream use — a future "wedge
cause proven, restore safe" citation, a sitting-2 request citing F123 as class-safety
proof, an Option-2 declination presented as technically forced — inherits the
overclaim. The finding must not be quotable as "the wedge class is proven safe
(n=6)" when the record's unit is n=1 sitting/boot.

**Suggested change (required).** E1 above. Whichever title is chosen, it must contain
(a) the phrase **"not single-variable"** adjacent to the causal clause and (b) the
grade **"strongly supported at n=1, scoped"** (or "mechanism CONFIRMED; live cause
strongly supported") in the title itself, and the body's first paragraph must open
with one coverage sentence: "CONFIRMED covers (i) the `lr`-clobber mechanism at two
independent static layers and (ii) the scoped n=1 live differential; *causal
sufficiency beyond this round/boot is strongly supported, not CONFIRMED
single-variable*." Do not leave the qualification only in §3.

---

### F2 (blocking) — The abort-class sentences are stated unconditionally; both validations grade the classification conditional on VA-0 unmapped, per-boot UNKNOWN

**Evidence.**

- T-441 §8: "The register/instruction mechanisms are CONFIRMED (vector/instruction
  fetch at `0x0A`; data load at `r3=0`). **Conditional premise — VA 0 unmapped:**
  the recorded stock state is `L1[0]==0` (nine C′ rounds, T-438 §4.1; TTBCR.N=1
  2026-12-02), and `L1[0]` was **not re-measured** on the run-6 boot (nor in run 5).
  The abort-class prediction is therefore **CONFIRMED conditional on the recorded
  stock `L1[0]=0` state; per-boot `L1[0]=0` on 2026-12-16 is UNKNOWN** from these
  inputs." §8 also notes `0x0A` bit1=1 (alignment-fault-first still in the
  instruction-abort class). T-442 §1.5 emulates `PrefetchAbort at 0x0A (unmapped
  fetch)` / `DataAbort at VA 0` — the parenthetical carries the condition; the
  unconditional class name in the draft does not.
- T-444 is explicit twice: §1.5 ("It does not prove … that VA 0 is unmapped on any
  given boot (abort *classification* stays per-boot UNKNOWN, as recorded)") and
  §7(iv) ("VA-0 per-boot state remains UNKNOWN (abort classification, not the
  trigger)"). The memset `r3==0` premise is likewise scoped: T-441 §4 (4-aligned
  node case, `0x40E62C58`; address/base mutant bites) and T-442 §1.1 ("Scoped to
  that call shape, not a general memset claim"); T-444 §1.3 re-derives it for the
  tail-callee's call shape.
- The draft's CONFIRMED (1) states: P2 "`pc = 0x0000000A` → **the Prefetch-Abort
  class**", S1 "`ldr r2,[r3]` with `r3=0` → **the Data-Abort class**" — no VA-0
  conditional, no aligned-node scope, no "handler never observed" fence. The LED
  qualifier (correctly PROVISIONAL) does not cover the classification: a reader can
  retain "F123 CONFIRMED the wedges were a Prefetch vs Data Abort" when the record
  confirms only "F123 CONFIRMED the *pop values and re-entry instructions*, which
  classify as … *if* VA-0 was unmapped on those boots (UNKNOWN)".

**Why it matters.** The conditional is the finding's most falsifiable CONFIRMED-adjacent
sentence: a future per-boot `L1[0]` read that found VA-0 mapped on a wedging boot
would undercut an unconditional classification while leaving a conditional sentence
standing with a revision note — the same design F121-E2 / F122-E2 require. The
conditional also separates what the *live differential* proves (trigger removed →
no wedge) from what it does *not* prove (which handler spun — no console capture).

**Suggested change (required).** E2 above. Split each abort sentence into a CONFIRMED
*mechanism* half (`pop pc = 0x0A`; `pop pc = 0x40E4F074` → `ldr r2,[r3]`, `r3=0` on
the aligned-node case) and a *conditional classification* half ("→ Prefetch- /
Data-Abort path **conditional on VA-0 unmapped** (recorded stock; per-boot UNKNOWN);
the abort handler was never observed, so the classification is an inference from the
pop values, not a captured abort"). One sentence in the CONFIRMED core; no
unconditional "the Prefetch-Abort class" / "the Data-Abort class" anywhere.

---

### F3 (should-fix) — "P1's exoneration of the SBZ encodings" overstates what P1 exonerates; "maint re-encodings" is unnamed

**Evidence.**

- The draft (§3 + commit `ff3bf68` + digest `c9169c42`) attributes the n=1
  differential to "P1's exoneration of the SBZ encodings". T-442 §3 is careful where
  the draft is not: §3.2 notes the frozen payloads *also* have `Rt≠15` DSBs
  (`p1:+0xFC,+0x104,+0x17C`; `p2:+0x138,+0x140`) — "the pattern is inherited from
  the p1 skeleton, not introduced by T-437/T-440. Slice/alias did fix the *class*
  (real ISB `c5,4` instead of ICIALLUIS `c7,c1,0`); only the `Rt` field remains
  non-conformant." §3.3: "the live record points the other way **for DSB at least**:
  run-5 P1 *completed* while executing the same `Rt≠15` DSB encodings. The SBZ item
  is therefore graded PASS as an *encoding-conformance* defect … and explicitly
  *not* as a wedge mechanism." The "for DSB at least" is load-bearing: P1 executed
  `c7,c1,0` ICIALLUIS, **never ISB** (T-444 §1.3 frozen control: "`t433_swap_p1/p2`
  still fail the census with ICIALLUIS present"); S1 executed ISB `c7,c5,4` with
  `Rt≠15`; T-443 emits `isb sy` (`0xF57FF06F`, `Rt=15`). P1's completion therefore
  refutes *DSB-SBZ-as-sufficient-cause*; it is silent on *ISB-SBZ-as-sufficient-cause*.
- The draft's "SBZ and `maint` re-encodings riding along" (log header lines 22–23;
  build §5; T-444 §5) is the strategy chain's honest non-single-variable statement —
  but neither the build report nor the draft enumerates the *maint* item. The T-443
  `maint` reshape (`adr+b` → `bl maint` / `bx lr` + `str/ldr lr,[ip,#0x2C]` unified
  exit, build §1/§6; V1 §1.1 branch audit) *is* the `lr` fix, not an independent
  confounder. Listing it alongside SBZ as a second rider double-counts the
  intervention and leaves the reader unable to price which rider needs exonerating.

**Suggested change.** E3 above. In particular, replace the plural "encodings" with
the singular scope ("DSB SBZ exonerated by P1"), add the ISB non-exoneration clause,
and either drop "maint" from the rider list or define it ("the `maint` call-convention
reshape is the `lr` save/restore itself"). Keep T-442's grade verbatim: SBZ is
*hygiene* (`dsb sy`/`isb sy` matching C′), **not a demonstrated wedge mechanism**;
the promotion must not list SBZ among wedge causes.

---

### F4 (should-fix) — The path scope ("acting paths; early refusals clean") lives only in the body; the title states the clobber unconditionally

**Evidence.**

- T-442 §1.4 is explicit and corrective: "On the **counter-guard refusal** path
  (counter ≠ seed, direct exit at the top of every payload), *all seven* payloads
  reach the tail with `lr == 0x4005C6F0`. … Any statement of the form 'every exit
  of payload X clobbers `lr`' is wrong; the correct statement is the scoped one."
  T-444 V1 §1.2 re-proves it for the rebuild (guard no-op, double-entry no-op,
  E1×7, F1, verify E1×4/F0×3 all at the sentinel). T-441 §5.3 documents it per image
  (each payload has one acting invocation + one no-op invocation; the no-op writes no
  `lr`).
- The draft's body *does* carry the scope ("the clobber is path-dependent (the acting
  paths; the early refusals clean)" — §1, and the Research state update carries it
  identically). The draft's title — "the `lr`-clobber at the `0x4005B8C4` tail call"
  — carries no scope. Per F121-E1, a qualification only in the body is not carried.
  The live wedges and the pending package are all on clobbering paths (T-442 §1.4),
  so the scope does not weaken the finding — but an unconditional title sentence is
  falsifiable by the very paths T-442 enumerates (any future refusal-path citation
  will contradict it).

**Suggested change.** E4 above. Either append the scope to the title's tail-call
clause or place the scoped sentence as the CONFIRMED core's second sentence
("On the acting paths (intended/main + memcmp-fail) …; early pre-check refusals
exit clean in all seven payloads — T-442 §1.4"). The promotion's "every wedging
payload" must be read as "every run-5/run-6 wedging payload *on its acting path*
(n=2)".

---

### F5 (should-fix) — The cross-task consistency check is directionally right but incomplete; five reconciliations are missing or compressed

**Evidence.** The draft's §4 (T-438 CONFOUNDED/retired scoped; X124 relation; F119
separation; T-437/T-440 superseded; nothing BLOCKED) covers the arc's headline. It
misses the reconciliations AGENTS.md's "Cross-task consistency before promotion"
requires ("the lead checks the new result against every finding, hypothesis and
in-flight task it touches, and records the check"). Checked against the record:

- **F119 (XHF-608) — the separation is correct in direction, compressed in content.**
  Checkpoint 4 §1 + XHF-608 title: region 0 = APP code `[0x40001820,0x40D5EFD0)`,
  region 1 = low DRAM `[0x40000000,0x40000950)`, `w=0x7FFF, r=0x0000`, `0x4043B580`
  INSIDE, hook window + rank-2 descriptor OUTSIDE, **hit→hang delivery UNKNOWN**.
  The draft's "the sink-logger wedge = the CodeSentry bus monitor — a separate
  confirmed mechanism" names the fence but drops the regions and the UNKNOWN
  delivery — the two facts a reader needs to see that the disjointness is
  *regional* (run-5 P2's OBJ0-buffer writes were outside both regions per the
  `08d36adc` correction: "no CodeSentry-region write") and that F119's hang path is
  itself undelivered. Suggested: "…a separate confirmed mechanism (F119: regions
  0+1 enabled, region 0 the APP code, hook window + descriptor OUTSIDE,
  hit→hang UNKNOWN); this finding's aborts are at VA 0 via the tail `pop pc`,
  disjoint from any fence hit."
- **Failure X124 (XHF-685) — the relation is right, the division of labour needs one
  clause.** X124 already states the mechanism (P2→`0x0A`, S1→Data Abort, blind spot,
  confounding, co-defects) and the draft correctly makes F123 "the live-supported
  causal conclusion" of which X124 is "the defect + blind-spot record". Add what
  X124 cannot supply without the differential: X124's mechanism was verified
  statically (T-441/T-442); F123 adds (a) the sentinel-gate closure on the rebuilt
  bytes (T-444) and (b) the n=1 live differential (log @ `ff3bf68`) + the scoped
  exoneration. X124 **stands**; F123 does not retire it. One sentence.
- **T-438 (XHF-682) — "retired" must stay scoped to *explanation of run-5/run-6*.**
  The correlate was PROVISIONAL n=3 (mechanism UNKNOWN, LED UNKNOWN — package
  critique `182447c`). The n=1 differential retires it *as the explanation for
  those two wedges* (now mechanistically explained), and exonerates the restore
  *on this round/boot only*. The draft carries the scoping ("exonerated on this
  round/boot, n=1, scoped") — keep that phrase *attached* to every "retired"
  sentence, including the title's, or "retired" will be read as universal safety.
  Also log T-441 §9's scoping of the T-438/T-437 overstatements ("post-restore path
  is clean in the bytes" / V4 `lr` decode without live-out — true of the
  memory/CP15 sequence, false of the tail `lr`; no validated finding contradicted).
- **T-437/T-440 approvals — "superseded" must distinguish binaries from structure.**
  The T-437 packages (slice `0414a294…` + verify `1b6877c5…`, approved eyes-open
  with wedge UNKNOWN — XHF-652 `80b78a0d`) and the T-440 alias build (`e3089259…`,
  approved as ladder (c) — `c51d3c38`) are superseded *as binaries* (all four
  defective payloads must never run live — X124; the OWNER-GO-T440-DRYRUN is VOID).
  The S6a structure (per copy S1→S2→VERIFY), the in-payload `len>0`/straddle checks,
  and the Rev-2 fix list are *carried* into T-443 (build §1, §3; T-444 V6). State
  both halves, or a reader will infer the design was discarded.
- **T-439 / Option 2 — missing entirely.** T-439 (XHF-683) evaluated the alias
  (T439-3 FAIL-as-proof, T439-4 INCONCLUSIVE-live-only/R-4a necessarily-live —
  validation §V5/V6). The eighth sitting's completion (§5 readout: slice-wedge →
  Option 2 as next ask) makes Option 2 unnecessary as fallback; the alias *bytes*
  remain defective (T-440 `lr = 0x40E4F070`) and the alias sequence remains
  live-untested. The promotion should state: "T-439 evaluation stands as Tier-0
  design knowledge; the alias route is not needed as fallback after the slice
  completes; no alias live claim is made." Without it, "no in-flight task
  contradicts" leaves the reader to discover XHF-683's open status.
- **Co-defects — missing.** T-442's other three checks (TableConstructionRefused fork
  + `l1_word_for`-outside-`try` correction; `_spki_ok` pre-swap drop; READ_RESTORE
  continue; timing gap; double restore — T-442 §§2–4) are recorded in X124 as
  §2 co-defects and fixed in T-443/T-444 (V2 + delta §9; gadget-phase double restore
  stated as residual). F123 covers *only* the `lr` wedge cause. State that
  explicitly; otherwise the finding's "defect + blind-spot" scope will be read as
  covering the co-defects, and T-442's SBZ-hygiene grade (§3.3) will be lost.
- **T-245 skeleton — missing.** The defect is a *regression* from the T-245 contract
  (`r0/r1/lr/sp` preserved, with its own clobber mutant — T-441 §6). One clause:
  "T-245 stands; the T-433→T-440 line regressed it."
- **Sitting-2 firewall — missing.** The COMPLETE digest `c9169c42` + Research state:
  "sitting 2 (the install) is NOT licensed by this go — its own Tier-3 go, with the
  candidate's content decided at that go." F123 is a *wedge-cause* finding; it does
  not prove install safety, class safety, or license any flash. Add the firewall
  sentence verbatim in substance. Likewise, "nothing BLOCKED" must be glossed as
  "no task carries BLOCKED status" — not "nothing is gated" (sitting 2 remains
  Tier-3-gated).
- **Evidence provenance — missing the lr-clean premise.** The differential's
  premise ("T-443 payloads *are* lr-clean") rests on T-444 (V1 64/64 on every exit
  path + delta 46/46; final pins §9: slice `03ca7e22…` 468 B, verify `7d57610c…`
  324 B, driver `b8075dd1…`, wrapper `93afa3ba…`). The draft cites the log @ `ff3bf68`
  but never cites T-444 or the hashes. Add them (§2), with the full commit list
  (`747ebe5`, `e966669`, `5ba87e8`, `bf6058d`, `bb98047`, `eb79e24`, `ff3bf68`) and
  both report paths + script paths, per F121-E6 / F122-E8 evidence-line practice.

**Suggested change.** E5 above. One reconciliation paragraph with the eight
bullets, filed as the finding's cross-task consistency record (F122-E6 house style).

---

### F6 (should-fix) — "Same cycle" and "only the `lr` defect removed" compress two riders the record enumerates

**Evidence.**

- The eighth sitting ran the same cycle *shape* at the sitting's scan-derived PAs
  (`0x7CF31000` / `0x7F79633E`, log lines 404–486; pre-arms lines 445/486), while
  run-5/6's target was `0x7CF34000` (direction `3827a7f9`; run-6 pre-arm PASS at
  `0x7CF34000`). Same L1 sections (`0x7CF` / `0x7F7` class); offsets differ within
  the 1 MiB sections. "Same live-entry cycle" without "shape" invites the
  byte-identical-PA reading.
- "With only the `lr` defect removed" (commit `ff3bf68`; draft §2) compresses three
  documented riders: (i) payload SBZ/maint hygiene (F3); (ii) the payload
  save-slot addition (`str/ldr lr,[ip,#0x2C]`, outwardly new OUT+0x2C traffic —
  audited by V1 §1.1: written by nothing else, seeded before the pop); (iii) the
  host driver/wrapper Rev-2 fixes (single class + lookups inside handlers, READ_RESTORE
  breaks, real-end-wall timing, pre-link `_spki_ok`, 10-pin set — build §3,
  V2/delta). (iii) is host-side and cannot have changed the armed-pop abort class,
  but "only" as written is falsifiable by the pinned driver delta
  (`b00ea5e4…` → `b8075dd1…` @ `bb98047`). The record's own cap ("not single-variable")
  is the honest form; the draft's "only" fights it.

**Suggested change.** E6 above. Name the three riders; keep "not single-variable" as
the headline for the differential.

---

### F7 (note) — Number, series, and evidence line: PASS with one hygiene item

**Evidence.**

- **Number free: PASS.** Filtered Linear queries (team `XHF`, `label: "finding"`,
  limit 50) show F122 (XHF-647) as the highest F-number; no `Finding F123:` issue
  exists (50 findings, F67–F122 with gaps; `hasF123: false`). The lead's dedupe is
  credible and matches the F121/F122 census method.
- **Colliding-number rule: PASS.** AGENTS.md's colliding range is
  F69/F71–F73/F99–F103/F106–F108. F123 is outside it. Failure X123 (XHF-673,
  "the T-426 split-REQ … 4-word write16 contract") is a different series (X-prefix,
  from X112). The draft's title "Finding F123" is correctly qualified; the body uses
  "Failure X124" / "Finding F119" qualified. First-mention discipline (never bare
  "F123"/"X123") is the only hygiene item: state it in the finding's header so a
  substring search cannot conflate the two series (E7).
- **Title convention: PASS in form** ("Finding FNN:" + technical lede is board house
  style), conditional on E1/E4 so the title carries its bounds.
- **Evidence line: must be completed** (see F5 provenance). The draft cites the two
  static commits + the log; the promotion should also cite T-443/T-444 commits,
  both report paths (`research/disassembly/T-441-lr-clobber-verification.md`,
  `research/validation/T-442.md`, `research/patches/T-443-slice-lrclean-build.md`,
  `research/validation/T-443.md`), both script pairs + SHAs as filed
  (`t441_lr_clobber.py` `be5099e4…`, `t442-lr-gate.py`, `t443-lr-sentinel.py`),
  payload hashes (slice/verify §1), the log path + commit, and the validator-side
  supersessions (T-442 §1.7 two emulator bugs; T-444 §1.6 three harness bugs; the
  builder's §3 "timing test in G4" citation — T-444 §8 correction 3/§9 still
  outstanding for the go request, cite the fake-clock test instead). Also log the
  log-header slip that must *not* propagate: the eighth-sitting log line 15 calls
  `t433_swap_p1` a failing reference ("the gate fails them all") — false for the
  `lr` gate (P1 passes; it fails only the frozen ICIALLUIS census, T-444 §1.3).
  The draft correctly passes P1; keep it.

---

## Review questions (assignment Q1–Q5) — answered

- **Q1 — Does the claim overclaim its evidence?** *In the body, no — the scoping is
  honest (n=1, not single-variable, LED PROVISIONAL, path-dependent). In the title
  and the CONFIRMED core's abort sentences, yes* (F1, F2). The mechanism is CONFIRMED
  statically at two independent layers (154/154 + 7/7; 96/96 + 36/36 — re-run PASS,
  mutants bite including address/base mutants per the owner gate). The causal
  *sufficiency-of-removal* rests on ONE non-single-variable differential whose
  attribution is *strongly supported* by argument (DSB exoneration + mechanism
  completeness), not by design separation — the record's own ceiling. Packaging it as
  CONFIRMED is acceptable **only** with the F118/F121/F122 pattern (CONFIRMED covers
  mechanism + scoped differential; causal sufficiency sub-graded strongly supported)
  and the title carrying the scope (E1). The LED PROVISIONAL qualifier **is** carried
  everywhere LED is mentioned (LED appears in §1 twice, qualifier in the same
  paragraph; title carries no LED) — PASS on LED. The abort-class sentences are the
  one place the body reads stronger than the evidence (unconditional classification
  vs conditional classification) — E2 fixes it.
- **Q2 — Is the title faithful to the scoped claim?** *No as written — it compresses
  three scope tags away* (F1, F4): "strongly supported / not single-variable" for the
  cause, the VA-0 conditional for the abort classes (not in the title at all — E2
  puts it in the body, which is the minimum), and "acting paths" for the clobber.
  The title *does* keep "(n=1, scoped)" and "exonerated on this round/boot" — to
  its credit — but per F121-E1, the remaining tags must join them. After E1/E2/E4:
  yes.
- **Q3 — Is the cross-task check complete?** *Directionally right, materially
  incomplete* (F5). The F119 separation is correctly drawn (disjoint wedge classes)
  but needs the regions + hit→hang UNKNOWN. The T-438 retirement is correctly worded
  *provided* the round/boot scope stays attached to "retired" (it does in the draft —
  keep it). X124's relation is correct (defect record vs causal conclusion) but needs
  the static-vs-live division. Missing: T-439/Option-2, co-defects, T-245, sitting-2
  firewall, T-444 provenance + hashes, "nothing BLOCKED" gloss, T-437/T-440
  binaries-vs-structure split. E5 supplies the full paragraph.
- **Q4 — Colliding-number rule?** *PASS* (F7). F123 is outside F69/F71–F73/F99–F103/
  F106–F108; no `Finding F123:` exists (highest F122 = XHF-647); Failure X123
  (XHF-673) is the X-series and distinct by prefix. The draft's "Finding F123"
  qualification is correct. Keep first-mention hygiene.
- **Q5 — Single best improvement (even if READY)?** *E1's title + first-paragraph
  coverage sentence.* It is the one edit that prevents the finding's inevitable
  compression into "the wedge cause is proven" and costs least (one sentence + one
  title clause). See the verdict box.

---

## Mission checklist (the plan-critic's ten items)

1. **Premises against the record — FINDING (fixed by E1/E2/E3).** The byte premises
   re-derive (all suites PASS; mutants bite, incl. address/base mutants: T-441
   memset `node+2` + masks; T-442 §1.3/§1.4; T-444 §1.4). Two premises the draft
   treats as CONFIRMED were not: causal sufficiency as single-variable proof (the
   record grades it strongly supported — F1) and unconditional abort classification
   (the record grades it conditional, per-boot UNKNOWN — F2). Owner corrections
   (HOLD `a0b04b73`, Option-1 decision, the run-5 write correction `08d36adc`,
   the V2 451 B correction `6be7ac0a`) are correctly noted in the record; the
   SBZ-exoneration premise must be narrowed to DSB (F3). Nothing cited as CONFIRMED
   is PROVISIONAL at the *mechanism* level the package claims (the static CONFIRMEDs
   are correctly scoped, path-dependence and baselines sound).
2. **The state the experiment runs in — PASS (with F2).** No experiment is run by the
   promotion. The noted state facts are carried: the payload runs in the armed-hook
   masked window long after boot (hook `0x124A`, `CODE_VA`, tail `0x4005B8C4`);
   per-view/UI structures and lever review are not involved. The only state caveat
   is the VA-0 / aligned-node conditional (F2) and the fact that the eighth sitting
   ran at scan-derived PAs on the sitting's boot (E6), not a re-measurement of
   run-5/6's `L1[0]`.
3. **Conclusions vs evidence — FINDING (fixed by E1).** The pre-declared readout for
   the completed slice leg is correctly scoped ("first confound-free live-entry
   sample; strongly supported at n=1; exoneration scoped round/boot" — build §5,
   T-444 V6, log header, digest). The promotion's outcome ("wedge class did not
   fire, therefore cause CONFIRMED") follows *as strongly supported*, not as
   CONFIRMED single-variable — the alternative explanations (ISB SBZ, the rider set
   in F6) are named in the record but not separated by design; the attribution rests
   on argument (P1 DSB exoneration + mechanism completeness), stated honestly in §3
   and lost in the title. E1 repairs the headline; no outcome claims more than the
   round can observe once the headline matches the readout.
4. **Controls and observation windows — PASS.** The controls are real and
   complementary: P1 (no restore, clean `lr`, completed) and C′ 9/9 (unused entry,
   clean `lr`) plus the eighth sitting (restore, clean `lr`, 6/6) as the discriminating
   control; the sentinel gate with frozen-defective controls (fails 4, passes 3+C′,
   mutant caught) is the missing control the chain lacked. The "clean" window is the
   sitting itself (6/6 `payload_status=1`, every restore PASS, verify + REREAD +
   DOUBLEREAD + O-SEEN + power-off, rc=0 in 12.4 s) — not a truncated watch; the
   wedge windows (armed-pop timeouts) were watched to timeout. The n=1 unit is one
   sitting/boot; 6 rounds inside it are not 6 independent sittings, stated correctly.
5. **Misreadable outcomes — FINDING (fixed by E1/E2/E6).** The promotion's own outcome
   is the misreadable one: any reader who takes the title at face value misreads
   strongly-supported as CONFIRMED single-variable (F1). The conditional abort
   classification (F2) and the "only"/"same" compressions (F6) are each a
   misreadable-outcome surface the promotion must pre-empt with its own pre-declared
   reading (the split consequences, the flag alternatives, the log-line absence —
   F121-E1/F121-E5 house style).
6. **Harness and emulator assumptions — PASS.** No gate passes because the harness
   was given the values the code expects (the X114 class): every load-bearing claim
   carries address/base mutants (T-441 7/7 incl. tail-pool + memset-mask; T-442 §1.3
   planted `mov lr,#1` + pool-negative control; T-444 §1.4 `str/ldr lr` swaps +
   L1/OUT-base + remap-word + tail-pool mutants) and the frozen-payload controls fail
   where they should. The emulator gap for the *live* claim (VA-0 per-boot state,
   abort-handler observation) is stated as UNKNOWN/conditional (F2), not assumed
   away. The live differential is hardware, not emulation.
7. **Hidden callers and runtime dispatch — PASS.** No "cold"/"unreachable"/"0 callers"
   claim rests on the function index or static edges; the `lr` census is a decoded
   word-by-word enumeration over reachable code `[0, tail+4)` with pools excluded
   (T-442 §1.2, the `rscmi` false-positive guard), capstone/xhalf as second decoders.
   The index's 38.5% / direct-edges-only limit is not invoked for any load-bearing
   claim.
8. **Tier and rules — FINDING (fixed by E5).** A finding promotion is Tier 0 (the lead
   proceeds on its own; the plan-critic gate is the required control, now applied).
   No camera, `.brn`/card, vendor-ops, protected-region, go-pinning, or CodeSentry
   rule is implicated by the promotion itself. The firewall gap is prospective:
   F123 must not license sitting 2 or any flash (E5). No live-arming rule is
   pre-empted once the firewall sentence is in.
9. **Failure modes and recovery — N/A to the promotion.** No modification or payload
   is proposed. The promotion's only action-guiding sentences (the four defective
   binaries must never run live; the sentinel gate is mandatory going forward) are
   themselves protective. Recovery for the underlying payload-fault class is the
   power cycle / battery pull (RAM-only, H13 never called — build §2 failure table),
   unchanged by this paper.
10. **Cost — PASS.** The promotion is the cheapest possible artifact: two verified
    reports + one validated rebuild + one log already exist; the finding costs one
    Linear issue + no new analysis. A second sitting to reach n=2 would cost a
    Tier-3 round for no epistemic gain the promotion needs (the CONFIRMED scope +
    strongly-supported causal sub-grade is the honest state; n=2 does not make it
    single-variable). Waiting would leave the wedge class cited only in comments.

---

## What could not be checked, and why

- **Per-boot `L1[0]` on the run-5/run-6/eighth-sitting boots.** No per-boot L1 dump
  for section 0 was taken on those boots (T-441 §8; T-444 §7.iv). The abort-class
  conditional (E2) is the honest treatment; closing it would need a fresh L1-read
  round, which no question here depends on.
- **The abort handlers themselves.** No console/abort-status capture exists for
  either wedge (the pop never returned; the wedge protocol records round+phase only).
  The LED→abort-class mapping stays PROVISIONAL and the handler identity stays
  inferred (T-441 §8, §11 unknown 4). The promotion correctly does not claim them.
- **ISB-SBZ hardware behaviour.** Whether `Rt≠15` ISB causes any abort on this SoC is
  INCONCLUSIVE offline (T-442 §3.3). The promotion takes T-442's hygiene grade and
  the DSB exoneration; it does not re-litigate the SoC question (E3 scopes the
  exoneration instead).
- **Byte-level re-verification of the decodes beyond re-running the suites.** All
  suites were re-run green and the mutants' biting behaviour confirmed by output;
  the byte arguments themselves are the validators' record, taken as settled per
  the critic's firewall (the validator checked the work is right; this review checks
  the promotion asks the right question and can't be misread).
- **Linear's full comment threads beyond those read.** XHF-652's arc (HOLD → decision
  → GO → COMPLETE), the task bodies (XHF-685–689, XHF-682), and the Research state
  update were read in full; older sitting comments were consulted only where the
  promotion cites them. Nothing above depends on an unread comment.
- **Whether sitting 2 (the install) should proceed.** A values + Tier-3 decision
  the record explicitly reserves to the owner (digest `c9169c42`; Research state).
  This review takes no position beyond requiring the firewall sentence (E5).

---

## Consolidated edits for the lead (to be answered per-point)

The lead answers each edit/finding in writing. Unaccepted blocking edits require
a stated reason (a "rejected" answer on E1/E2 would in this review's judgement
force HOLD until the title and CONFIRMED core are re-specified).

| # | Sev | Edit |
|---|---|---|
| E1 | blocking | Retitle with the CONFIRMED scope in the title (strongly supported at n=1, scoped, not single-variable; mechanism CONFIRMED) + first-paragraph coverage sentence |
| E2 | blocking | Abort classes conditional everywhere (VA-0 unmapped, per-boot UNKNOWN; aligned-node `r3==0`; handler never observed) |
| E3 | should-fix | Narrow SBZ exoneration to DSB; state ISB non-exoneration; define/drop "maint" rider; keep SBZ as hygiene, not wedge cause |
| E4 | should-fix | Path scope in title and/or first body sentence (acting paths; early refusals clean) |
| E5 | should-fix | Complete cross-task paragraph: F119 regions + UNKNOWN, X124 stands, T-438 scoped retirement, binaries-vs-structure, T-439/Option-2, co-defects, T-245, sitting-2 firewall + "nothing BLOCKED" gloss, T-444 provenance + hashes |
| E6 | should-fix | "Same cycle shape" + riders enumerated (PAs this boot; save-slot; host Rev-2 fixes); drop "only" |
| E7 | note | Series hygiene (Finding F123 / Failure X124 / Failure X123 first-mention qualified) + dedupe + evidence hashes + supersession log (incl. log-header p1 slip + G4 timing-citation correction) |

*Offline, read-only. Report defects; do not fix. The lead owns the canonical
grades and the Linear record.*

---

## Addendum — E1–E7 conversion check (2026-12-16, lead's final wording)

**Verdict: READY — each of E1–E7 is carried in the final wording supplied for the
Finding issue; the issue is created with this wording.** No further edits required.
Checks are of the supplied summary wording (title + two graded parts + cross-task
paragraph + series note) against the E1–E7 edits above and the underlying record
(T-441 §1–§11 @ `747ebe5`; T-442 §§1–5 @ `e966669`; T-443 build @ `5ba87e8`;
T-444 validation @ `bf6058d` + delta @ `eb79e24`; log @ `ff3bf68`).

| # | Edit | Carried? | Evidence in the final wording |
|---|---|---|---|
| E1 blocking (title + coverage) | **PASS.** Title now: "…the static mechanism CONFIRMED at two independent layers; the causal sufficiency STRONGLY SUPPORTED by the live differential (… — n=1, scoped, not single-variable)…" — both grade tags travel in the title, adjacent to the causal clause. Body re-graded into two parts (Part 1 CONFIRMED mechanism; Part 2 STRONGLY SUPPORTED n=1 scoped) — the first-paragraph coverage sentence F121-E1 required. "Is" no longer states single-variable proof as fact. |
| E2 blocking (abort conditionals) | **PASS.** P2: "the Prefetch-Abort class, CONDITIONAL on VA-0 unmapped (the recorded stock `L1[0]==0`; per-boot on 2026-12-16 UNKNOWN — T-441 §8) and on the handler's behavior, never observed." S1: "`r3 = 0` (the 4-aligned-node memset effect) — the Data-Abort class, conditional on the same VA-0 state." No unconditional class remains; mechanisms vs classification split matches T-441 §8 / T-444 §1.5. Handler-never-observed stated once for the pair — reads as applying to both, as intended. |
| E3 (DSB-only exoneration) | **PASS.** "The DSB-SBZ encoding is exonerated by P1's completion (P1 executed the same DSB MCR form — T-442 §3.3, 'for DSB at least'; the ISB-SBZ encoding is NOT directly exonerated by P1, which executed ICIALLUIS, not ISB — the SBZ re-encoding is hygiene, not a claimed wedge cause)." `maint` riders now enumerated ("the `bl maint`/`bx lr` call-site re-encoding") rather than unnamed. |
| E4 (path scope) | **PASS.** First sentence of Part 1: "…left `lr` non-restored at the `0x4005B8C4` tail call **on its ACTING paths (the early refusal paths are clean in all payloads — T-442 §1.4)**." E4 as written allowed title and/or first body sentence; the scoped first sentence carries it and bounds every following "every … payload" sentence. |
| E5 (cross-task) | **PASS.** Paragraph carries all eight reconciliations: T-438 retired scoped ("as the run-5/run-6 wedge EXPLANATION … exonerated on this round/boot, n=1 scoped"); Failure X124 stands; F119 fully separated ("separate confirmed mechanism; whether a CodeSentry-region hit would hang is UNKNOWN — XHF-608; this finding covers only the run-5/run-6 swap-payload class; not conflated"); binaries superseded vs S6a + Rev-2 carried in T-443; T-439 fallback stands, unneeded; co-defects separate (NOT wedge causes); T-245 stands; sitting-2 firewall ("licenses NOTHING live"); "nothing BLOCKED by this finding"; T-444 provenance + hashes (slice `03ca7e22…`, verify `7d57610c…`, driver `b8075dd1…`). F119 regions compressed to "over the APP code region" with the XHF-608 citation — sufficient given the citation; no conflation remains. |
| E6 (shape/PA/riders, "only" dropped) | **PASS.** "Same cycle SHAPE — … per copy S1 → S2 → VERIFY, at the sitting's own PAs (`0x7CF31000`/`0x7F79633E` this boot; the run-5/6 span-head `0x7CF34000` was a different boot's offset)" + riders enumerated (payload `dsb sy`/`isb sy` + `bl`/`bx` + host Rev-2). Attribution restated as "the removal of the `lr` defect (with the stated riders) eliminated the wedge — n=1, scoped to this round and this boot." ("Only" dropped, as noted.) |
| E7 (series hygiene) | **PASS.** "Finding F123 (the highest prior is Finding F122, XHF-647); outside the colliding range (F69, F71–F73, F99–F103, F106–F108); fully distinct from Failure X123 (XHF-673 — a different series, fully qualified at first mention)." Dedupe + qualification discipline satisfied. |

No new overclaim was introduced by the conversion: the two-part grading is cleaner
than the draft's single CONFIRMED label, the conditionals match T-441 §8 / T-444
§1.5 verbatim in substance, and the attribution sentence keeps the riders attached to
the eliminated-wedge claim. The earlier ground-truth re-runs and checklist stand
unchanged. **READY — proceed to create the Finding issue with this wording.**

*Conversion check offline, read-only. No Linear writes. The lead owns the canonical
record.*
