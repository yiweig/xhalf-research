# Plan-critic sign-off — T-432 split revision (the final gate before the dry-run plan)

**Role:** `plan-critic`. **Date:** 2026-12-15. **Mode:** offline, read-only, Tier 0.
No camera work, no build, no Linear writes. This file is the critic's only write.

**Package reviewed:** the corrected design `research/patches/T-430-swap-design-rev2.md` @ `de279ee`
(lead's C1+C3 corrections on the split revision @ `f11bbc5`); the T-431 census
`research/disassembly/T-431-confirm-cancel-census.md` @ `be3a671` + its validation
`research/validation/T-431.md` @ `3f51f4a`; the T-432 focused re-validation
`research/validation/T-432.md` @ `cf197ff`; the owner's split decision (Linear
`XHF-677` comment 2026-12-15, `XHF-679`); the T-430b correction history
(`XHF-677` comments, `research/validation/T-430b.md`).

**Ground truth re-run by me (not repeated from the validations):**
`t431-validate.py` 40/40 PASS; `t432-validate.py` **59/60, exit 1, sole FAIL
`W6-worktree-eq-commit`** (the expected post-correction provenance pin — see F8),
`--self-test` 68/69 with 7/7 mutants caught; `t430b-validate.py` **118/121,
sole failures `R2-seen-fourpart`, `R4-contradiction`, `R7-d11-substance`** —
exactly the three names on the record. `git show de279ee` is the design file
only (21 insertions, 8 deletions); the C1 sentences and the C3 wording fixes
are in that diff as claimed, with one exception (F4).

## Verdict

**EDITS REQUIRED (narrow, Tier-0 prose only; no new validation cycle on code facts).**

The split is implemented faithfully, the census foundation is validated, the
button discipline is correctly derived, and the harness story is honest. One
recovery instruction is unsafe as written (F1, blocking), one failure class is
still ungraded (F2), and the lead's "C3 applied" claim is one item short (F4).
Fix F1 (and preferably F2–F4) in the design text, re-check by text diff, and
the package may go to the owner as the dry-run plan. Nothing here reopens the
write path, the state machine, or the write-freedom proof.

---

## Numbered findings

### F1 — BLOCKING: O-VIOL's recovery ("power off") can instruct a mid-install power cut

**Evidence.** §8 O-VIOL (`research/patches/T-430-swap-design-rev2.md:1201`):
OK at eStage=3 → `0x404990E0 bl 0x40485D00` reached in sitting 1; recovery
"**STOP. Do not proceed.** Power off, report to the lead/owner immediately
with the full log." The census (T-431 §2.2, state 3) shows the install call
is the commit engine (`Setup_FwUpgradeProcess` → `0x405ADE18` at
`0x40485E70`); on return `r0==0` it sleeps, sets eStage=5, draws Done with a
"wait PWR key" loop. No evidence on the record shows a power-off *during*
that engine call is safe, and the flash headline (§6.4, F9) is that an
interrupted/failed flash leg can boot-loop recoverable by none of power
cycle / battery pull / menu reflash / H13. Prescribing an immediate power-off
after the boundary is crossed therefore risks converting a benign stock
reinstall (the dry-run candidate is re-signed stock — a completed install
would be a stock reinstall, recoverable via the §0.1 stock-menu route) into
a mid-NAND-write cut, the one outcome the split exists to avoid.

The pre-crossing case is correctly handled elsewhere and must not be
conflated with the post-crossing case: §4.6's eStage=3 row (line 841) says,
if the owner *finds himself* on the power-message screen, do **not** press
OK, press CANCEL (write-free from eStage=3), power off, report — that is
safe because the install call has not fired. O-VIOL is the different case
where it *has* fired.

**Suggested change.** Split O-VIOL recovery into the two cases explicitly:
(a) owner on eStage=3 but OK not yet pressed — the §4.6 CANCEL route above;
(b) OK at eStage=3 already pressed (ProcessDrawer / engine running) — **do
not power off until the camera itself shows Done (eStage=5) or the fail
drawer (eStage=8); then power off and report as a live incident** (candidate
is re-signed stock, so a completed install is a stock reinstall, not a mod;
state which key was trusted at flash time per §6.4). Carry the same sentence
into the dry-run plan's session card. This is a wording fix to one §8 row;
the validator's W3 confirmation of the row's *existence* is unaffected.

### F2 — SHOULD-FIX: two post-swap failure branches have no §8 row (version-gate fail; copy/timeout fail)

**Evidence.** §4.6 sitting-1 step 1 names only three post-swap-attempt
outcomes: pass → eStage=2 (O-SEEN leg), verify-fail → O-REF, `OlderVer` →
O-OLDERVER. The executed code has more branches on that same attempt
(T-431 §2.2): the version gate `0x40485F08` can fail for non-`OlderVer`
reasons (environment/model checks — T-431 §5: high-temp, battery, card,
`r5&8` stat, model; it returns 1 and sets Err/eStage=8) and posts the
`0xF6000032` fail state; state 1 can also fail with `Copy Failed!`
(`0x40498F1C`) or `BtTimeout!` (`0x40498EE4`) before verify. Neither is
named in §8 for the §4.6 leg (the priming abort list in §4.1.1 step 4 names
them, but that list is scoped to priming). A version-gate failure *after* a
passing verify is the dangerous misread: grading it as O-REF ("swap missed
the window / key wrong") would be wrong — the swap demonstrably worked —
and would send the lead diagnosing the wrong copy. Both branches end in
no-install, so safety is not at stake, only correct grading and recovery.

**Suggested change.** Add one row (e.g. O-VFAIL) covering "verify passed but
the version gate failed (any cause incl. `OlderVer` handling except the
O-OLDERVER wrong-file case), or copy/timeout fail at state 1": pattern =
fail drawer / `0xF6000032` fail state with the pinned hash on the card;
meaning = swap may have worked, gate environment/file anomaly; recovery =
power cycle (the O-BROKENFW recovery), diagnose the gate cause before any
retry; explicitly *not* O-REF. Alternatively state in O-REF's pattern that
it covers verify-nonzero **only**, and route gate/copy failures to O-FAULT
with that recovery. Either is acceptable; silence is not.

### F3 — SHOULD-FIX: Return at eStage=2 and the double-OK during the ~20 s verify are ungraded ambiguities

**Evidence.** (i) §4.6's chain bullet says "Cancel (or Return) posts
`0xF1000035`", but the button table's Press column authorizes CANCEL only,
and O-SEEN requires "CANCEL executed" literally. The census proves Return
routes identically and write-freely (`0x4047CDEC` → `0xF1000035`; validator
W2 notes the design authorizes only CANCEL, "stricter, safe"). If the owner
presses Return, the camera does the right thing but the log cannot grade
O-SEEN — a success misread as a procedure failure (or, worse, argued either
way after the fact). (ii) After OK at eStage=1 the design waits "~20 s"
for the drawer change, but never says "hands off — do not press OK again
until the screen changes". A second OK during the busy/verify interval is
an unprobed event-interleaving case (T-431 §8: UI event interleaving NOT
PROBED); the new C1 "no other events" sentence (lines 860–863) covers it
in principle but an impatient owner will not read a category sentence as a
hands-off instruction.

**Suggested change.** One line in §4.6 step 1 ("after OK, press nothing
until the drawer changes; a second press is a stop") and one line in the
eStage=2 row ("Return is the same write-free chain but is not the
authorized press — if pressed, grade O-CANCEL without O-SEEN, or authorize
it explicitly"). Wording only.

### F4 — SHOULD-FIX: C3 is 3 of 4 applied — Appendix B's invariant sentence still contradicts its own table

**Evidence.** The lead's record (XHF-679 comment, `de279ee` message) claims
C3 applied. Verified in the diff: header fragment repaired (lines 30–32),
"passed iff" → "REACHED only after" (lines 804–807), Appendix B candidate
row qualified (line 1495), six-requirements count (line 1492). **Not**
fixed: Appendix B's invariant sentence (lines 1482–1486) still reads
"§9 residuals are **untouched** … plus the **two** N1/N2 hygiene words",
while the same table's R1 row *changes* the §9 R1 grade (writer-side CLOSED
by `6daf07a`) and lists **three** N-rows (N1, N2, N3). Validator §7(ii) of
`research/validation/T-432.md` named exactly this. §12 target 10 (line
1392) likewise still calls O-SEEN "four-part" against §8's "six in full".
The table itself is complete and honest, so nothing safety-relevant depends
on the summary sentences — but a change log whose invariant sentence is
false is exactly the kind of record the owner will (rightly) probe.

**Suggested change.** "§9 residuals untouched except the R1 grade row" and
"the three N1–N3 hygiene fixes"; §12 target 10 "(six-part, …)". Three
word edits, no re-derivation.

### F5 — SHOULD-FIX (plan completeness): the sitting-1 go needs the candidate's offline-verify gate stated, or O-REF stays ambiguous

**Evidence.** §4.1.1 step 1 pins the candidate by hash + "candidate version
`2.00.07`", and §6.2 step 6 specifies the offline verify (owner image vs
owner key "Verified OK" + both cross-fails). But no sentence makes §6.2
step 6 a *precondition of the sitting-1 go*. Without it, a candidate with a
bad `V` (or a wrong version field) fails verify even with a perfect swap,
and O-REF/O-BROKENFW cannot distinguish "swap missed" from "candidate bad"
— a wasted sitting and a misdiagnosed one. Flash-readiness *for install*
is correctly carried as not-built (C4; sitting 1 never installs, so it is
not load-bearing there), but the dry-run plan must state the distinction
plainly: (a) Tier-1 builds the re-signed stock and offline-verifies the
exact bytes before sitting 1's go; (b) the independent flash-readiness
review on the exact hash is a *sitting-2* gate, not a sitting-1 gate, and
must not be read as outstanding against sitting 1; (c) the candidate's
content remains an install-go decision at sitting 2 (§4.8), never a default
carried from sitting 1.

**Suggested change.** Add the §6.2-step-6 PASS + version-field check as an
explicit sitting-1 go precondition in §4.1 (one sentence) and carry (a)–(c)
verbatim into the dry-run plan. Wording only; §6 is a spec, not a build.

### F6 — NOTE: O-REF and O-BROKENFW describe the same event; state the precedence

**Evidence.** O-REF's pattern includes "the menu verify of the pinned owner
hash returns nonzero → `BrokenFW!` at the SetupMenu state"; O-BROKENFW's
pattern is "menu shows `BrokenFW` for the pinned owner hash (verify-fail…)".
Both fire on the same screen with the same recovery (power cycle; diagnose
as O-REF). This is duplicate grading, not ambiguous *success* — neither row
can be satisfied by the wrong file or an install — so it is safe, but the
log will show two rows for one event.

**Suggested change.** One clarifying clause (e.g. in O-BROKENFW: "the UI
rendering of O-REF's verify-fail branch; grade O-BROKENFW, recover as
O-REF"). Optional.

### F7 — NOTE: carry C2 and the key-leave residual into the plan as go-blocking bench items, with a stop-if-unidentified rule

**Evidence.** T-431 §9 items 2 and 5 + validator §8: the post-verify screen
is the same OK/Cancel/Return dialog with only the drawer changed; the
VerMsg format is major/minor-only (`2.00 -> 2.00`); visual identification
was not — and offline cannot be — validated. The eStage=1 vs eStage=2
"what the owner sees" cells (lines 839–840) name drawers by address, which
is not a human-usable cue. As the validator notes, *no* pre-sitting bench
can reach eStage=2 (that requires a passing verify + version gate, i.e.
the post-swap state itself), so sitting 1 is necessarily the first live
exposure — C2 correctly stays a first-live bench item, but the plan must
treat it as go-blocking for the CANCEL press, not as a footnote.
Separately, T-431 §9.5 requires the key-leave indirect
(`0x404A9738` / `blx r3 [+0x68]`, formally INCONCLUSIVE at one bounded link,
validator §3) to be carried as a named residual in the plan; the design
carries only the generic R2 RAM-dispatch bound (§9, line 1241).

**Suggested change (plan, not design).** The dry-run plan states: a positive
description of the expected post-verify screen (to be photographed/logged
*before* any press), "if the post-verify screen is not positively
identified, press nothing — stop", and the key-leave indirect as a named
residual with its ROM bound. No design edit needed beyond F3's hands-off
line.

### F8 — NOTE (verified, no action): the harness story is honest as told

**Evidence.** I re-ran all three harnesses. The t432 harness on the current
(corrected) tree is 59/60 exit 1 with the sole failure being its own
provenance pin (`W6-worktree-eq-commit`: working tree must equal the
validated `f11bbc5` blob) — the *expected* marker of a correction moving
past the validated revision, exactly as XHF-679 states; the 60/60 was on
`f11bbc5`, self-test 7/7 mutants. The t430b harness's 118/121 with the same
three stale-token failures (pre-split §4.6/§8/§13 tokens superseded by the
split) is what I reproduce; it remains the pinned-state harness, not the
current gate. The lead's comment launders nothing: it names the pin's
meaning and the staleness cause. The owner package should cite the current
gate as "59/60 + 7/7, sole failure the provenance pin" rather than a bare
"60/60".

---

## Answers to the six review questions

1. **Owner's split, implemented faithfully?** Yes, subject to F1. Sitting 1
   ends at confirm-REACHED + CANCEL + power off (§4.6 steps 1–4, §0, §4 ask),
   with "no install under any outcome" stated in §0, §4 and §4.6 step 5, and
   the eStage=3 OK / install boundary named forbidden presses. Every
   pre-F1 failure branch (O-PRIME/O-RES/O-NR/O-AMB/O-FAULT/O-NOGO/O-REF/
   O-OLDERVER/O-BROKENFW/O-AB, S0–S6, F1–F8) ends in no-install + a named
   recovery; F2 names the two branches still missing. Sitting 2's charter
   (§4.8) licenses nothing without its own Tier-3 go ("No part of sitting
   1's go covers sitting 2"; content pinned at that go; O-SEEN
   sitting-1 result as necessary precedent). The candidate is re-signed
   stock with flash-readiness "not yet built" — an install-go decision,
   never a default (§4.1, §4.8, §6).
2. **Button discipline, owner-proof?** Correctly derived from the census
   (OK@1 only; CANCEL@2 only; NEVER Cancel/Return@1 with the
   `B:\USER_RES\*.BIN` divergence basis at `0x40498DE8 bl 0x40452664`;
   major/minor-only honesty with the screen's appearance as the cue), but
   the *visual* distinction between eStage=1 and eStage=2 is not yet
   owner-usable (F7 — C2 carried, correctly, as a first-live bench item
   that the plan must make go-blocking). T-431's five procedural
   conditions are all present: explicit discipline (§4.6 table), positive
   criterion stated (appearance/state change — visual ID itself unvalidated,
   C2), staged file remains (twice), expected eStage=6 screen + now the
   explicit stop-on-mismatch and no-other-events sentences (C1, lines
   854–863, verified in the `de279ee` diff).
3. **Outcome table complete and unambiguous?** O-SEEN's six requirements
   (pinned hash + verify-pass + version-pass + confirm REACHED + CANCEL +
   power off) are stated as a conjunction with install removed — no install
   path can satisfy it in sitting 1. O-CANCEL (write-free, file left),
   O-FORBID (a: OK@2 → CANCEL from eStage=3, report; b: Cancel@1 → void
   write-free claim, consult validator) and O-VIOL each carry a recovery —
   except O-VIOL's recovery is the wrong one (F1). F2/F3/F6 are grading
   gaps and overlaps, none of which can produce a false success.
4. **Conditions' dispositions honest?** C1 applied and verifiable in the
   diff (both sentences). C3 applied except the Appendix B invariant
   sentence (F4) — the lead's "C3 applied" is overstated by that one item.
   C2/C4 carried where they belong (bench item; Tier-1 chain). The harness
   story is stated without laundering (F8, independently reproduced).
5. **Regression clean?** Yes. `f11bbc5` touches only the design file;
   S0–S4 byte-identical, S5 wording with recovery unchanged, S6 split as
   declared, D1–D11 sentinels intact (validator W6 re-derived; my re-runs
   concur). Appendix B's table accounts for every delta except the F4
   summary-sentence errors. S6 is correct: sitting-1 S6 = power cycle,
   install never offered, "proceed to install" sitting-2-only.
6. **Package readiness?** With F1 fixed (and F2–F4 as wording edits), yes.
   On the record the owner needs: the validated foundation (T-428/T-429),
   the census + its validation (stop-condition answered YES for the
   post-verify cancel, with the stage-1 divergence), the split's structure
   and sitting-2 charter, the button procedure with the divergence basis,
   the outcome table, the candidate identity + flash-readiness status
   (F5's sitting-1/sitting-2 distinction to be stated), the bench items
   (C2 first-live, key-leave residual), and the Tier-1 build chain's scope
   (re-signed stock build + §6.2 offline verify, starting only after this
   sign-off — no build, no flash-readiness claim in this package). The
   dry-run plan itself (sitting-1 session plan + Tier-3 go request) is
   the lead's next document, not this one.

## Checklist (plan-critic, per the role card)

1. **Premises against the record — PASS with F4.** Census facts re-derived
   by two independent validations (555-function/42,131-instruction walker;
   40/40 + 12 mutants); citations verified against the diffs; no
   CONFIRMED-over-PROVISIONAL inflation found. F4's invariant sentence is
   a record-prose error, not a premise.
2. **State the experiment runs in — PASS.** The eStage machine is reached
   only in the SetupMenu flow after the §4.1 priming on the same power-on;
   the trigger (OK@1 → copy/verify/version) is the located
   `0xF1000036` route; USB/lever conflicts are out of this session's shape
   (cable in, owner at camera, priming same power-on).
3. **Conclusions vs evidence — PASS with F6.** O-SEEN is a conjunction
   that cannot be satisfied by any install path or wrong file; the
   O-CANCEL overlap is a conjunction, not a competing grade. O-REF /
   O-BROKENFW overlap is duplicate grading with identical recovery.
4. **Controls and observation windows — PASS.** Each comparison has its
   pre-declared row; the ~20 s staging+verify wait and the ≤30 s/round
   ceiling are carried; "clean" is never claimed from a short look (the
   cancel closure is code-proven, not time-proven).
5. **Misreadable outcomes — PASS with F2/F3.** The full-buffer / stale-value /
   timer class is handled by the candidate-pinned rows + re-read memcmp +
   torn-key analysis; the remaining misreads are the ungraded
   version-gate failure (F2) and the Return/double-OK ambiguities (F3).
6. **Harness and emulator assumptions — PASS (F8).** No gate passes only
   because the harness was fed expected values: the byte checks are
   independent re-derivations with address/base mutants; the text checks
   are the W1–W7 statements themselves. No emulator is load-bearing for
   the cancel claim (static closure + any-branch scan).
7. **Hidden callers / runtime dispatch — PASS (bounded).** The cancel
   claim does not rest on the function index or static edges alone: an
   any-cond/Thumb/BLX-imm whole-slice scan, pool/MOVW/data-word probes,
   and 85 enumerated indirect sites. The one formally INCONCLUSIVE link
   (key-leave `+0x44`/`+0x68`) is bounded by ROM evidence (F7: carry it
   by name in the plan).
8. **Tier and rules — PASS.** Sitting 1 is correctly Tier 3 (first live
   use of the L1-remap write class) with its own go; sitting 2 is a
   separate Tier-3 go; nothing is armed during normal use (hook restored
   and verified, drivers fail-closed, RAM-only undo); `.brn` guard,
   `[0x000,0x400)` window rule, vendor-op ban, go-pinning and CodeSentry
   fence are all carried (§11, §4, §13). The candidate `D:\FPUPDATE.DAT`
   is not a `.brn`/`firmware*` file.
9. **Failure modes and recovery — FINDING (F1).** Every other mode names a
   power-cycle / abort recovery that holds (S0–S6, F1–F10, §7 confirmed
   against F104/F105/CurrVer); O-VIOL's post-crossing recovery is the one
   mode whose prescribed recovery (immediate power-off) is unsupported and
   potentially worse than the violation. F9/F10 remain honestly headed as
   recoverable by none / not by H13.
10. **Cost — PASS.** No cheaper route to the same answer remains open:
    the census is static and done; the visual criterion (C2) cannot be
    bench-closed before the sitting that alone can reach eStage=2; the
    candidate offline verify (F5) is the cheap pre-go gate that prevents
    a wasted sitting.

## What I could not check, and why

- **Live behaviour of any kind** (Tier-0 design review; the camera was not
  touched and no live driver was run — INCONCLUSIVE (live) by construction,
  as every validation in the chain states).
- **The key-leave indirect at run time** (`+0x44` RAM value, `0x404A9738 →
  blx r3 [+0x68]`): formally INCONCLUSIVE on ROM evidence alone (T-431
  §8); closing it needs the boot-time RAM-array initialisation census the
  validator names, or the live sitting itself. Carried as a bounded
  residual, not a blocker.
- **The power-off hardware path and the engine's behaviour under an
  interrupted install**: outside the APP slice and the census scope. This
  is precisely why F1 cannot be waved through — the record contains no
  evidence that a mid-install power-off is safe.
- **The visual appearance of the eStage=1 vs eStage=2 screens**: static
  analysis confirms the drawers and the format string, not what the owner
  sees (C2; first-live bench item).
- **Linear comments beyond XHF-652/677/678/679** and the `Research state`
  document (predates this chain; not used as evidence by the validations
  either).

*The critic does not fix the plan. The lead answers each finding in
writing; unresolved points travel with the package to the owner.*

---

## Re-verification appendix (2026-12-15, lead's fixes @ `e8b626c`)

**Scope of the diff re-read:** `git diff de279ee..e8b626c` — one file
(`research/patches/T-430-swap-design-rev2.md`, 24 insertions, 10 deletions),
four hunks only: §4.1 go-gate paragraph, §8 rows (O-FORBID, O-VIOL, new
O-GATEFAIL/O-COPYFAIL, O-BROKENFW precedence), §12 target-10 count,
Appendix B invariant sentence. No §3/§5/§7/§9/§10 substance, no S-row,
no O-SEEN/O-CANCEL text, no gate, descriptor, or recovery-link change.
Harness re-run by me on the fixed tree: `t432-validate.py` **59/60, sole
FAIL `W6-worktree-eq-commit`** (the provenance pin — expected, the tree
has moved past the validated `f11bbc5` blob to the corrected state);
`--self-test` 68/69 with **7/7 mutants caught**; the validator's pinned
tokens ("defined violation", "STOP. Do not proceed.", "treat as a live
incident") are present in the new O-VIOL text, so the substantive
design-text checks stay green.

- **F1 — ADDRESSED.** The O-VIOL row is split exactly as specified:
  (a) on eStage=3 with OK unpressed — STOP, do not press OK, CANCEL via
  the write-free chain from eStage=3, power off, report; (b) OK pressed,
  engine fired — **DO NOT POWER OFF WHILE THE ENGINE RUNS**, let the
  camera reach its own terminal state (Done/eStage=5 "wait PWR key" or
  the fail drawer), then power off per the screen, live incident, with
  the worst-case honesty (completed install of the re-signed-stock
  candidate = stock reinstall recoverable via §0.1; the mid-write cut is
  the only unrecoverable outcome). No instruction on the record now
  prescribes a mid-install power cut. The (b) "STOP. Do not proceed."
  reads with the following sentence as "no further presses / do not
  continue the sitting", not "freeze the camera" — unambiguous in
  context.
- **F2 — ADDRESSED.** O-GATEFAIL (verify-pass + non-OlderVer gate
  failure) is explicitly NOT O-REF, abort + no flash + report the exact
  wording; O-COPYFAIL (Copy Failed / BtTimeout) is abort + no engine +
  card diagnosis. Precedence is clean: OlderVer wording → O-OLDERVER,
  verify-pass + other gate wording → O-GATEFAIL, verify-nonzero →
  O-REF/O-BROKENFW. No new ambiguity: neither row can be satisfied by a
  wrong file or an install, and both end in no-install + a named
  recovery. *Minor imprecision (note, non-blocking):* O-COPYFAIL's
  pattern says BtTimeout occurs "before any verify ran" — by the census
  (T-431 §2.2) BtTimeout is the verify cross-core timeout (`r7==2`),
  i.e. after the copy. The grading/abort/no-engine recovery is still
  correct; the dry-run plan may gloss BtTimeout as the verify-timeout
  branch.
- **F3 — ADDRESSED (grading conservative; one rationale clause
  overstated — note below).** Return at eStage=2/3 is now a forbidden
  press and a double-OK during the in-flight verify is a stop/report
  (unmodeled re-entry). Forbidding Return is the right conservative
  default regardless of mapping. *Correction I record for honesty:*
  Return was in fact mapped — the census/T-431 validation list
  `0x4047CDEC` among the cancel-closure roots (it posts `0xF1000035`
  identically) — so the row's "was not mapped as write-free" should
  read "is not the authorized press in this design". The grading stands
  either way; this is record wording, not a gate, and I do not hold the
  sign-off for it.
- **F4 — ADDRESSED.** Appendix B's invariant now says §9's R1 is
  updated by its own row ("'§9 untouched' would be false") and the
  hygiene words are N1/N2/N3 (three); §12 target 10 now reads
  "the four-part core plus the two closing requirements — six in full".
  Both verified in the diff.
- **F5 — ADDRESSED.** §4.1 now states the sitting-1 go gate as a
  distinct sentence: the built candidate must pass the §6.2 offline
  verify before the sitting-1 go; flash-readiness remains the
  sitting-2 gate.
- **F6 — ADDRESSED.** O-BROKENFW carries the precedence rule (more
  specific wins; SetupMenu fail-screen = O-BROKENFW; O-REF = re-read
  failure + non-screen refusals; priming-time BrokenFW = O-PRIME).
- **F7/F8 — as specified.** F7 remains the dry-run plan's duty (C2
  visual criterion + key-leave residual as go-blocking bench items);
  F8's harness reproduction is acknowledged on the record. Nothing
  further is owed from the design on either.

**No drift beyond the F-fixes.** The four hunks are the F1–F6 changes
above and nothing else; the validated substance (write path, descriptor,
O1/O2/O3, recovery story, D1–D11 sentinels) is byte-untouched in this
diff.

### Final verdict

**SIGNED OFF.** The blocking flaw (F1) is removed, F2–F6 are applied as
specified, and the two imprecisions noted above (the Return rationale
clause; BtTimeout's placement in O-COPYFAIL) are record wording on the
safe side that do not change any gate, grading, or recovery. The package
may proceed to the owner's dry-run plan (the sitting-1 session plan with
its own Tier-3 go request). The Tier-1 build chain may start on the
owner's word per XHF-677; flash-readiness stays the sitting-2 gate, and
C2/key-leave travel into the plan as go-blocking bench items per F7.
