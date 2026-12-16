# The lr-fix route decision — the strategy options package (2026-12-16)

**Status:** Rev 2 — PROPOSAL for the owner's route decision (his HOLD §3, step 4); the
plan-critic's E1–E6 applied. NOTHING runs live; **NO TIER-1 REBUILD starts without his pick.**
The camera stays off and stock.

## The verified common ground (both options build on this)

**Failure X124, CONFIRMED at two independent layers** (T-441 @ `747ebe5`, 154/154; T-442 @
`e966669`, 96/96 + 36/36): the `lr`-clobber — every wedging/pending swap payload leaves `lr`
non-restored at the `0x4005B8C4` tail call, where the tail-callee consumes it as its return
address (the hook caller `0x4005C6EC: blx r3` enters with `lr = 0x4005C6F0`). The mechanisms:
run-5 P2 -> `pc = 0x0A` -> the Prefetch-Abort class (**the red-LED association PROVISIONAL, two
samples**); run-6 S1 -> the payload re-entry -> the Data-Abort class (**the green-LED association
PROVISIONAL**); the T-440 alias and the T-437 verify still carry it. **The LED mapping is
PROVISIONAL (two samples); the VA-0-unmapped condition is per-boot UNKNOWN; the clobber is
scoped to the ACTING paths — the early refusal paths are clean in all payloads.**
**T-438's live-entry-restore correlate is CONFOUNDED, not refuted — the live-entry-restore safety
stays UNKNOWN until tested without the `lr` bug.** The T-245 skeleton contract once preserved
`lr` with its own clobber mutant — the discipline was lost across T-433 -> T-440 (every emulator
initialized `lr = 0` and halted at the tail).

## The common requirements (whichever option the owner picks)

1. **`lr` preserved:** never written in any payload — a different scratch register, or an
   explicit save/restore; the payload exits the tail call with the entry `lr` intact.
2. **The mandatory non-zero `lr` sentinel (`0x4005C6F0`) preservation gate at tail entry + an
   `lr`-clobber mutant in every emulator, gate suite and validator** (the T-442 test is
   reusable); the frozen-ICIALLUIS control kept green alongside it.
3. **The co-defect fixes folded in:** the `TableConstructionRefused` class alias **and** the
   `l1_word_for` call moved inside the guarded block (T-442's correction: the class alias alone
   does not fix `live_slot_invariant`) + the refusal test; the DSB/ISB re-encoded as the
   architectural `dsb sy` / `isb sy` (`0xF57FF04F` / `0xF57FF06F`, matching C′ — **hygiene, not
   a claimed wedge cause**: run-5 P1 completed with the SBZ encodings); the `_spki_ok(owner_pem)`
   check restored pre-link (**the loss is pre-swap only — the post-swap SPKI reread gate stands;
   the pre-link check catches a garbage 451 B before it reaches the link, as t437's rc-6 path
   did**); **the wrapper pins `owner_pub.pem` by SHA-256 before the link opens — REQUIRED, not
   optional: the two-directional candidate verify does NOT substitute (a replacement key passes
   it)** — and the wrapper's complete imported-file pin set (the delegated driver included)
   verified per the T-440 lesson; the t437 driver's `READ_RESTORE` immediate-break in
   `leg_reverify`/`leg_reread`/`leg_doubleread`; the `run_round` timing fix (`t1 = time.time()`
   moved after `warm_pop()` + `rd(OUT_OFF + 0x20)` so the 30 s ceiling actually times the armed
   pop — the real end wall recorded) and the no-double `restore_and_verify` on the failure
   paths.
4. **The same gate discipline as before:** the rebuild validated with fresh decoders and the new
   sentinel gate; the plan-critic; then a fresh Tier-3 go request on exact pins; the wedge
   protocol standing (the exact round + phase recorded, no re-run that night); sitting-1 scope;
   **NO INSTALL under any outcome.**

## Option 1 — the T-437 live-entry slice + verify, rebuilt with `lr` preserved

**What it is:** the S6a structure unchanged in shape (per copy S1 [0,336) -> S2 [336,451) ->
VERIFY; 4 slice pops + 2 verify pops; the live entry remapped and restored as designed) — with
the payloads' `lr` never written and the SBZ encodings replaced.

**What it tests: the discriminating datum.** The wedge record's two binary factors (restored-live
/ clobbered-lr) have never been separated live. This round separates them: same live-entry
writes as runs 5/6, `lr` clean.
- **If the SLICE leg completes:** the wedge is eliminated with the `lr` defect removed —
  **not a single-variable experiment** (the SBZ re-encoding and the scratch-register changes ride
  along; the causal attribution rests on P1's exoneration of the SBZ encodings + the complete
  `lr` mechanism, stated at n=1) — the `lr` hypothesis strongly supported as the wedge cause;
  **and the live-entry restore is exonerated on this round and this boot — the n=3 confound
  broken (scoped: one round, one boot, n=1)**; the sitting's success criterion achieved on the
  simpler route.
- **If the SLICE leg wedges:** the `lr` hypothesis is refuted as sufficient — the wedge lives
  elsewhere in the swap class (the correlate resurrects as a candidate, or a third factor);
  **Option 2 becomes the natural next ask** (its never-write-a-live-entry premise now more
  attractive). **A READ-leg wedge instead leaves the slice class untested (INCONCLUSIVE) and the
  decision unchanged** (the run-5 warm-pop precedent keeps the unexplained class in scope for
  any leg).

**The risk, stated plainly:** it deliberately re-enters the live-entry-write class — the
confounded correlate's class. The `lr` fix is verified statically, not live; if the correlate was
ALSO real (a co-cause), this round wedges.

**T-441 names this the smallest discriminating next round; T-442's §6 is explicitly
either/or — the investigator views are NOT unanimous, and the decision is the owner's.** Why
the `lr` finding changes the why-not-(a) calculus: the owner rejected the (a) probe because
run-5 P1 had already survived the same maintenance classes on the live entry — a repeat sample
with no new variable. **This is not that repeat: with `lr` clean, it is the FIRST sample of the
live-entry class that separates the two correlated factors.** The information objection that
killed (a) does not apply to the `lr`-fixed round.

## Option 2 — the T-440 alias + verify route, rebuilt with `lr` preserved

**What it is:** the alias structure unchanged in shape (16 composed rounds; 4 alias pops + 2
verify pops; the live entry never written; the pre-arm alias-zero read; the per-round live-slot
invariant) — with the alias payload's `lr` never written **and the verify payload REBUILT
lr-clean** (the reused `t437_verify.bin` is defective; the reuse advantage is gone — both
options now rebuild both payloads).

**What it tests: the route, not the mechanism.**
- **If it completes:** the sitting's success criterion achieved with the correlate removed by
  construction; the wedge record gains a clean alias-class sample; **the wedge cause stays
  UNKNOWN** (a knowledge debt, acceptable if the route works).
- **If the ALIAS leg wedges:** the alias class is refuted live (the owner's UNKNOWN-as-a-sequence
  framing realized); the mechanism question stays open; **per the owner's contingency, the
  (b)-class discriminator — now the lr-fixed live-entry round — returns as its own decision.**
  **A READ-leg wedge instead leaves the alias class untested (INCONCLUSIVE) and the decision
  unchanged.**

**The risk, stated plainly:** the alias class has ZERO live samples — its per-pop risk is not
lower than Option 1's by any evidence; the class is simply different (the owner's framing:
composed of live-sampled parts, the combination unproven).

## The readouts side by side

| | **Option 1 (slice, lr-clean)** | **Option 2 (alias, lr-clean)** |
|---|---|---|
| The live entry written? | Yes (remap + restore, as T-437 designed) | **Never** |
| Tests the `lr` mechanism? | **Directly (the discriminating datum)** | No |
| If the leg completes | The `lr` hypothesis strongly supported (n=1); **the live-entry restore exonerated on this round/boot — the confound broken**; the criterion achieved | The criterion achieved; the wedge cause UNKNOWN |
| If the leg wedges | `lr` refuted as sufficient; the correlate resurrects; Option 2 the next ask. **A read-leg wedge = INCONCLUSIVE, the decision unchanged** | The alias class refuted; the (b) discriminator returns per the contingency. **A read-leg wedge = INCONCLUSIVE** |
| Payloads rebuilt | slice + verify (both lr-clean) | alias + verify (both lr-clean) |
| The common requirements | identical (the fixes + the sentinel gate + the gate discipline) | identical |

## The retired ladder, the dominated hybrid, and the standing statutes

- **The retired ladder:** (a) the maintenance-only control — retired (the owner's
  low-information rejection stands, and the `lr` mechanism now explains both wedges without
  needing the live-entry question; a maintenance-only round samples neither factor); (b) the
  no-data-write remap+restore discriminator — **absorbed into Option 1**: the `lr`-fixed slice
  round tests the full real shape (write + restore + verify) and strictly dominates (b) — if it
  completes, it exonerates more than (b) would; if it wedges, it refutes as much.
- **The hybrid (Option 1 then Option 2 in one sitting) — priced and rejected as dominated:** a
  wedge in either leg ends the night per the protocol (the second leg never runs); if Option 1
  completes, the sitting's criterion is already achieved and the alias sample is redundant that
  night; the hybrid only doubles the armed-pop exposure against the unexplained wedge class.
  **Sequencing across sittings buys the same information at half the nightly exposure.**
- **The standing statutes carried by BOTH options (from the sitting plans verbatim):** the
  `.brn` guard + the day-of attestation + the owner at the camera + the 3600 s host kill + a
  NEW log + sitting-1 scope + **NO INSTALL under any outcome** + the go pinned to exact hashes
  (any camera-side change voids it).

## The presentation, no steering

Both options stand on the same verified ground with the same mandatory fixes. The difference is
what the sitting BUYS: **Option 1 buys the discriminating datum at the cost of deliberately
re-entering the confounded class; Option 2 buys the route's goal at the cost of leaving the
wedge cause UNKNOWN.** T-441 recommends Option 1 as the next live spend (the mechanism question first); T-442's §6 is
either/or; the owner's earlier ladder reasoning valued route-progress over mechanism-knowledge
(his why-(c) over why-(a)). All views are stated; the decision is his.
Whichever he picks: the rebuild carries every fix above, the sentinel gate in every layer, and
the fresh Tier-3 go request comes to him on exact pins after validation and the critic.
