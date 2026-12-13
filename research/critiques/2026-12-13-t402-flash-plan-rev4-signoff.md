# Plan-critic sign-off review — T-402 flash plan Rev 4 (the two-file cycle, the new mod hash)

**Assignment:** scoped review, per the owner's 2026-12-13 routing — *"A plan-critic sign-off, then
bring the Tier-3 request back with the new mod hash."* This review covers the **Rev 4 update alone**
(`research/plans/2026-12-13-t402-flash-plan-rev4.md` @ `7552bd1`). The prior plan's Rev 2/3/3a was
already critiqued and signed off (reviews @ `492eea8` and @ `daba2ee` — every point accepted and
applied); it is checked here only for disturbance by Rev 4, not re-litigated. The PLAY check has
since completed live (2026-12-13, refusal observed); Rev 4 records it as the gate.

**Reviewed record (read in full, read-only):**

- `research/plans/2026-12-13-t402-flash-plan-rev4.md` @ `7552bd1` (Rev 4)
- `research/images/T-402-mod-rebuild.md` @ `3a70ee2` (T-402 build, 17/17)
- `research/validation/T-402-flash-readiness.md` @ `21504b3` (executed-verifier re-review, 26 checks,
  READY WITH CONDITIONS)
- `research/disassembly/T-392-version-comparison.md` @ `34bcf63` + `research/validation/T-393.md` @
  `dbb75d6` (gate semantics; 41/41, value + offset mutants bite)
- `research/disassembly/T-395-currver-readers.md` @ `db1d79a` (readers census; 129/0)
- `research/patches/T-400-discriminator-deltas.md` addendum @ `3cfa403` (T-403 scheme delta)
- `research/plans/2026-12-11-t377-flash-plan.md` @ `943aee9` (Rev 3a, the signed-off standard)
- Linear XHF-612 (T-377, incl. the 2026-12-13 scheme-change comment with the validated
  re-confirmation and Requirement 2 effects), XHF-638 (T-402)
- The critic's own prior reviews @ `492eea8`, @ `daba2ee`

**Mode:** read-only (repository + Linear reads). No camera, no live run, no Linear write, no
re-validation suite. The critic cross-checked every hash string, every version value, and the gate
table against the build and validation reports; no stale hash (retired
`55528d6f…` / `2e6e6d6c…`) appears anywhere in Rev 4 (grep, zero hits).

---

## Verdict: PROCEED WITH CHANGES — sign-off conditional on one Tier-0 record step (F1) and four Tier-0 text edits; no new evidence, no rebuild, no re-review

Rev 4 **delivers the owner's scheme change soundly**. The two-file cycle is mechanically correct
against the validated gate semantics, the genuine-stock revert is genuinely byte-identical and
correctly installed, the completed PLAY check carries correctly as the gate with the accept side
honestly flagged as unexercised, and nothing the signed-off prior plan settled is weakened in
substance. The effects statements are precise against the T-395 census.

It does **not** yet get an unconditional sign-off, for one material reason: **the plan's RECORD of
the completed PLAY check does not yet exist in the canonical record** — the plan asserts the live
result and cites it as *"recorded on XHF-612,"* but XHF-612's comments contain no such record (the
latest is the 19:35 scheme-change comment), nor does XHF-638 (build + readiness only) nor git history
(no PLAY report commit). A Tier-3 go document must not be the sole record of its gating live
observation. That is F1 — a lead record-posting step, not a plan-substance defect. The remaining
points (F2–F5) are Tier-0 clarity edits of the same class the prior sign-off required.

**The single most important edit (F1):** the dated PLAY round report — the stock file's hash, the
confirm, the refusal after ~20 s staging, the UI observations, the file's removal — posted on
XHF-612 before the Tier-3 go, so that the plan's "recorded on XHF-612" is true. With F1 and the
F2–F5 text pass done, the Tier-3 request may return with the new hash `a6a2b62c…` without further
critique of Rev 4.

---

## Findings ordered by severity

### F1 (P2, required before the go — the lead's record step) — The completed PLAY check is asserted in the plan but absent from every canonical record the critic can reach

**Evidence.**

- Rev 4 (`…-rev4.md:33`) states: *"The PLAY check passed live: the stock file (…) on the card; the
  update confirm (the OK of the cancel/ok dialog); the camera refused — ~20 s of processing (…)
  then the 'latest firmware already installed'-class warning … The observed UI details recorded on
  XHF-612 (the offer line not shown on this path; the staging delay; the dialog)."*
- XHF-612's comments (read in full, `list_comments` 2026-12-13): the latest is the scheme-change
  comment (19:35), whose Requirement 1 re-confirmation says only *"The live PLAY check (2026-12-13,
  the observed refusal) confirmed the gate's refusal behavior on-camera"* — no round report (no
  card-state note, no offer observation, no file-removal note). No later comment exists.
- XHF-638's comments: the build report and the flash-readiness report only. Git history (through
  `7552bd1`): no PLAY report commit; the only record of the live result is Rev 4's own §"THE GATING
  OWNER CHECK — COMPLETED" and its commit message.

The plan is therefore currently its own evidence. The plan-critic gate exists precisely so a Tier-3
go never rests on an assertion only the go document repeats. Every other load-bearing premise in
Rev 4 is anchored in a committed, validated record (Q1–Q2); the PLAY result is the sole exception.

**Suggested change (required).** The lead posts the dated PLAY round report on XHF-612 (file SHA
`3c1c6629…`, the OK confirm, the ~20 s staging + refusal, the offer-not-shown observation, the file
removed afterwards), then the plan's citation is true as written and the sign-off takes effect. No
plan-text change follows from this step; no re-run is needed (Q3).

### F2 (P3, same pass — hygiene) — The ROM-leg bullet drops the Rev 3a standard's scoping

**Evidence.** Rev 4 (`…-rev4.md:44`) reads: *"the summed range exactly `[0,T)`; the sole whole-file
reader a disabled stub; **V non-verifier**"*. Rev 3a — the signed-off standard (@ `943aee9`, critic's
F2) — scoped this deliberately: *"`V` is dispositioned non-verifier **in the held code**"* (T-401's
disposition; `V`'s purpose stays UNKNOWN from bytes, T-117 §8.4), and named the STOP→census closure
explicitly. Rev 4's bare "non-verifier" invites the clean-pass misreading the F1/F2 edits were
written to prevent (that `V` was never a candidate), one tier down in severity only because the
task numbers (T-399/T-401) still point at the full history.

**Suggested change.** *"…the sole whole-file reader among the APP's update-file consumers a
disabled stub; **`V` dispositioned non-verifier in the held code** (T-401's outcome (ii), closing
T-399's STOP-as-named-candidate)"*. No evidence or hash change.

### F3 (P3, same pass — one clause) — The go's coverage of the revert is ambiguous

**Evidence.** Rev 4's standing rules (`…-rev4.md:49`) give the go *"for the exact hash
`a6a2b62c…` (the revert step uses the stock hash `3c1c6629…`, already the owner's own file),"* and
step 3 (`:39`) runs the revert *"whenever you choose."* Rev 2, by contrast, pre-declared the go's
extent verbatim (*"This go covers EXACTLY: the PLAY check on the stock, then the mod 2.00.07, then
the revert 2.00.08 whenever you choose it"*). Installing genuine stock over the mod is a flash in
Tier-3 terms ("any flash or update"); whether the current go covers it or it needs its own go is the
owner's call to record, not to leave implicit in a parenthetical.

**Suggested change.** Add one clause, either way: *"This go covers the mod flash and, whenever you
choose, the genuine-stock revert"* — or, if the owner prefers, *"the revert needs its own go."*
The ("already the owner's own file") parenthetical should be kept for what it settles (no new
build/review for the revert).

### F4 (P3, hygiene) — Two compressions in the effects statements need their scopes back

**Evidence.**

- Rev 4 (`…-rev4.md:29`): *"the EXIF/BT/getters still report 2.0006 (no comparison anywhere)."* T-395
  (the census Rev 4's §"flash-readiness evidence" relies on) reports a **split**: the rev-bearing
  readers (BT `DscFwVersion`, the getters → CLBT OSD, device-info dump, COLDDATA) report `2.0006`,
  while the EXIF/XMP/movie/SD-log strings are **major/minor only** (`2.00` / `0200` — they would show
  `2.00` even if the getter rev were bumped, T-395 §4.7). The operative claim ("stock-like") is true;
  the single number is a compression.
- "(no comparison anywhere)" lacks the census's own scope. T-395 §5's finding is *"no in-APP
  comparison of the copies was found"* (CONFIRMED **bounded**), with external consumers (phone app, PC
  software, calibration tool) **UNKNOWN** — a scope the XHF-612 re-confirmation itself carries
  ("none compared with the gate" in the held APP; the phone app sees `2.0006`). Unqualified, it
  contradicts T-395's own named residual.

**Suggested change.** *"the EXIF/BT/getters still report stock-like (the rev-bearing readers `2.0006`;
the major/minor-only EXIF/XMP/movie strings `2.00` — no comparison in the held APP)."* None of this
changes the plan's decisions (the owner's 2026-12-12 consistency decision — leave the copies — already
prices it in).

### F5 (P3, hygiene) — Operative steps drop the full-battery call-out

**Evidence.** Rev 2's PLAY setup required *"the full battery."* Rev 4's flash step (`…-rev4.md:37`)
carries the never-power-off discipline for the ~5-minute update but not the battery precondition.
Nothing else changes; this is one word restored at the operative step.

**Suggested change.** Step 1: *"…the update menu; the confirm (OK); the ~5-minute update — **full
battery; never power off, never touch the camera during it**…"* (The offer-line read — `2.0007` /
`2.0006` — may be noted as a secondary check; the completed PLAY check showed it is not always drawn
on the confirm path, so it must not be required — see Q3.)

---

## Per-question verdicts (the assignment's Q1–Q6)

### Q1 — Does Rev 4 deliver the owner's scheme change soundly? **SOUND — mechanics verified; the inconsistency is covered by the cited census**

- **Mechanics vs the validated gate.** The gate compares the candidate container's `FFSD_BRN` version
  against the running APP's hard-coded `CurrVer` (T-392 §3, validated T-393 Check 2 with the value
  mutant `#6→#7` and the offset mutant `#9→#8` both biting). V3's immediate *is* the compared
  `CurrVer.rev` datum; V2 feeds the context string `"2.0000"` at `+0xb` and `[r4+5]`, neither read by
  any drawer (T-395 §4.2). Rev 4's table follows directly from the T-392 branch tree on the actual
  immediates: stock (6) → mod (7) installs; mod (0) → stock (6) installs; mod (0) → mod (7) installs;
  stock → stock refuses (the live-observed case). The build's read-backs (FFSD (2,0,7) by string **and**
  nibble parse; CurrVer words `0xE3A02000` / `0xE3530000`) and the validator's gate matrix on the
  actual bytes agree with the plan row-for-row.
- **The deliberate CurrVer-lower-than-stock inconsistency.** No held consumer is affected that the
  record does not cover: the T-395 readers census (129/0, CONFIRMED **bounded**) enumerates the
  copies (gate V1/V2/V3; the creator; the BT builder; the boot log; the getters → EXIF/XMP/movie/
  COLDDATA/log) and finds the gate to be the only version comparison *in the held APP* (T-395 §5;
  XHF-612 Requirement 1 carries exactly this citation). The re-confirmation's citations check out
  against the reports — it is not an appeal to an unexamined claim. The residual the census names
  (direct-`BL` scope; indirect/computed paths; the 61.5% unindexed APP; external consumers UNKNOWN)
  is inherited unchanged from the signed-off plan and is out of reach of this route's decision points
  (a missed updater-side reader can at worst refuse pre-write, leaving the camera bootable — the
  prior sign-off's Q4 argument, unaffected by the scheme change since the version bytes sit outside
  the summed regions and the executed loop's read range, build §3.3, validation §1).
- One notation worth the owner's eye, not a defect: with `CurrVer` (2,0,0), a hypothetical candidate
  (2,0,0) would itself refuse (`0 ≤ 0` → OlderVer) — which is why "≥ (2,0,1)" in Rev 4 is written
  correctly, and why the cycle needs the (2,0,7) candidate rather than a (2,0,0) one. The plan's
  numbers are consistent with the tree at this edge too.

### Q2 — Is the revert step correct? **CORRECT — the genuine stock file, complete in substance**

- The revert is the stock file itself, SHA `3c1c6629…5d68`, whose standing proofs are the F117
  round-trip (re-proven twice in the T-402 run: fresh `t339_roundtrip.py` and in-memory 11-part
  reassembly, both `3c1c6629…5d68`) and the T-399/T-401 evidence the plan carries. No build, no new
  hash, no new review — correctly nothing to re-review, since there is no new byte.
- The plan's step (host-verified `3c1c6629…` as `FPUPDATE.DAT`; confirm; stock behavior returns) is
  complete: post-revert the installed APP's immediates are `(2,0,6)` so `CurrVer` is back to
  (2,0,6), and the cycle is repeatable exactly as tabulated. "Whenever you choose" plus the standing
  rules cover the card discipline (file on the card only during the active step, removed after). The
  only gap is the go-coverage sentence (F3) — the mechanics are right.
- The retired 2026-12-11 revert (`2e6e6d6c…`, a built 2.00.08) is not referenced in Rev 4's operative
  steps (zero hits, grep-verified). The supersession is recorded in the build report §9 ("left in
  place, untouched") and the XHF-612 scheme-change comment ("the go is WITHDRAWN pending the
  rebuild").

### Q3 — Does the completed PLAY check carry correctly? **YES — the record is honest and no re-run is needed**

- Rev 4 records the refusal as the gate with its result and states plainly that *"the mod flash will
  be the accept side's first live exercise."* That framing is exactly right: the PLAY check's purpose
  was to live-confirm the refusal leg (equal/older → OlderVer, no worker), which the refusal
  satisfies; the accept leg (stock → mod installs) is what the mod flash itself exercises, under the
  same go, with outcome (ii) pre-declared for a refusal (*"a different gate or a wrong file; report"*).
  A re-run of the refusal would add nothing the mod flash does not itself test.
- The plan does not oversell: it names the offer-line observation the check actually produced (not
  shown on this path — consistent with T-392's §5 ordering caveat, UNKNOWN from bytes) rather than
  claiming the Rev 2 offer read, and it records the file's removal. The residual weakness is F1's:
  the live result currently lives only in this paragraph. The check's substance is sound; its
  canonical posting is what is missing.
- The pre-declared outcomes (i)–(iv) are preserved and still exhaustive over the flash's outcome
  space; the "what if it installs" branch of the original PLAY gate is no longer needed (the check
  is done), correctly.

### Q4 — Is anything from the signed-off prior plan weakened or contradicted? **NO — substance intact; four hygiene items (F2/F3/F5)**

Checked item by item against the signed-off standard (Rev 2 @ `cfa16c3` + Rev 3a @ `943aee9`):

- **The risk headline** — verbatim, first, unchanged: the verifier-reject boot loop recoverable by
  NONE of power cycle / battery pull / menu reflash / H13, with the executed-verifier review on the
  exact new hash and the owner-accepted ROM-leg bound as the mitigations. ✓
- **The failure-mode split** — present with the same four cases (mod-install refusal / mid-flash
  error-return / first-stage load failure → H13's static scoped model / verifier reject → the boot
  loop). ✓
- **The never-power-off discipline** — in the operative step. ✓ (Full-battery dropped: F5.)
- **The card attestation** — compressed to *"the card holds `FPUPDATE.DAT` only during an active
  update step (removed after)"*. The `.brn`/`firmware*` standing rule is a USB/PTP-path guard; at the
  menu flash the owner's at-camera custody plus one-file-on-card plus host-verify is the carried
  substance. No weakening beyond the compression. ✓
- **The go-pinning** — go for the exact hash `a6a2b62c…`; any image change voids the request. ✓
  (Revert coverage: F3.)
- **The retired images and hashes** — zero occurrences of the retired mod/revert hashes in Rev 4; the
  old plan document's hashes are superseded by XHF-612's dated withdrawal ("the old hashes retired")
  and Rev 4's own header ("superseding Rev 2/3/3a for the version scheme and the revert"). No stale
  hash lives in any operative step. ✓
- **The PLAY gate's stock binding** — the host-verify steps in steps 1 and 3 carry full hashes; the
  refusal predicate the PLAY check confirmed is the version model the plan relies on. The Rev 2
  offer-read guard is (correctly) not re-required in the completed-check frame. ✓

### Q5 — The effects statements: precise per the record? **PRECISE, modulo two scoped shorthands (F4)**

- Display `"2.00"`: T-395 §4.2 (drawers read major/minor only). ✓
- Offer reads the candidate (`2.0007` / `2.0006`): T-395 §4.3. ✓ (Not always drawn on the confirm
  path — noted by the plan; no claim depends on it.)
- EXIF/BT/getters "still report 2.0006": true of the rev-bearing readers; the major/minor-only
  EXIF/XMP/movie strings report `2.00` (F4). "Stock-like" — the operative word — is accurate
  throughout. No material overclaim.
- Anti-downgrade disabled ≥ (2,0,1) while modded, restored on the stock revert: verified against
  the T-392 tree (Q1) and XHF-612 Requirement 2. ✓
- The 1.x nuance (major 1 < 2 still refused even while modded): correct per the tree's
  `NewVer.major ≤ 1 → OlderVer` branch. ✓
- Beyond the effects paragraph: "the mod can be re-flashed afterwards … the two-file cycle,
  indefinitely" follows from the matrix; "every future mod reuses 2.00.07" is the scheme's definition
  (each future mod still needs its own build, executed-verifier review and go — carried in the
  standing rules and T-403 §A.3; the "ever" claims no exemption).

### Q6 — The sign-off verdict. **PROCEED WITH CHANGES (see Verdict at top)**

Rev 4 gets the critic's sign-off conditional on F1 (the PLAY round report posted on XHF-612) and the
same-pass Tier-0 edits F2–F5. The Tier-3 request may then return with the new hash
`a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557` without further critique of
Rev 4. **The single most important edit is F1** — the gating live observation must be in the
canonical record before the go, not only in the go document.

---

## Checklist (plan-critic, items 1–10 — applied to Rev 4)

1. **Premises against the record — PASS with F1.** Every premise was re-checked against the committed
   record: the gate semantics (T-392/T-393, mutants biting), the readers census (T-395, bounded scope
   as cited), the scheme re-confirmation (XHF-612, Requirement 1 + 2 — citations verified against the
   reports), the build (T-402 @ `3a70ee2`, 7-byte diff, read-backs, matrix), the executed-verifier
   re-review (T-402 @ `21504b3`, stock == mod, biting control, READY WITH CONDITIONS), the ROM-leg
   evidence (T-399/T-401, validated — carried forward correctly). Nothing re-asks an answered
   question; the retired ladder is genuinely retired. F1 is a record-completeness defect about the
   PLAY result, not a premise error.
2. **The state the experiment runs in — PASS.** The flash runs in the update menu with the updater
   holding the container buffer; the gate exists in that state and reads the running APP's own
   immediates, which the mod's `CurrVer` (2,0,0) sets. Per-view structures are not at issue for a
   menu-path flash. The OFF→ON marker's drawer lives in the setup-value panel (the census's
   single-owner/never-boot/never-update scope), reachable post-install without USB — no state
   mismatch.
3. **Conclusions vs evidence — PASS.** Each pre-declared outcome follows from what the round can
   observe: install + marker = the pipeline proof; refusal here = a different gate or a wrong file
   (the version model is live-settled, so no other version reading is offered); mid-flash failures
   split as signed off. The "true byte-identical rollback" claim follows from the genuine file, not
   from an inference. The alternative explanations (wrong file, different gate) are named in the
   outcomes.
4. **Controls and observation windows — PASS.** The builder's 17/17 mutant gates (including the
   retired `V2/V3 = 07` rejection) and the validator's 26 checks (in-range flip bites; blob-region
   flip correctly inert) are the controls; the verification is an immediate UI observation with no
   long-window "clean" claim; the ~5-minute update is watched, never powered off.
5. **Misreadable outcomes — PASS.** The outcomes pre-declare each misreadable case with its reading:
   a refusal is not a version-model refutation (it is already live-confirmed); the marker's absence
   is a verification failure recovered by the stock revert, not a flash failure; the boot loop is
   distinguished from a mid-flash error-return. The completed PLAY check's own readings (refusal,
   installs) were settled before the scheme change and are unchanged.
6. **Harness and emulator assumptions — PASS.** The executed verifier was run over stock and the new
   mod on the identical harness as T-377/T-396, with a biting in-range control and the blob-region
   inert control; no value the code expects was synthesized. The gate emulation was doubly
   implemented (builder + validator) on the actual bytes.
7. **Hidden callers and runtime dispatch — PASS (scoped).** No "cold / 0 callers" claim rests on the
   function index: the gate's callers are a raw branch census (3 sites), T-395's negatives are
   bounded (literal/raw/MOVW/ADR scans; the indirect/computed blind spots named), and the executed
   verifier's read-range boundary is documented with a control on the inert side. The one-way the
   scheme could bite silently (a computed/alias reader of `CurrVer`) is the named residual the
   census prices in.
8. **Tier and rules — PASS with F3/F5.** Correctly Tier 3 (first live flash of this payload class;
   owner go pinned to the exact hash; any image change voids it). Nothing stays armed during normal
   use — after the flash the camera runs the mod's APP only, and the card carries nothing between
   steps. First stage and NAND header untouched (verified, build §4). No vendor ops, no opening the
   camera, no CodeSentry interaction. The F3 go-scope and F5 battery items are housekeeping.
9. **Failure modes and recovery — PASS.** The headline's recoverable-by-none boot loop stands at the
   top; every other outcome is recoverable by the stock revert (which the scheme exists to make a
   genuine byte-identical rollback). No failure is recoverable by none of the four routes beyond the
   named headline case.
10. **Cost — PASS.** The scheme is strictly cheaper than the ladder it retires: one image instead of
    a mod/revert pair, no revert build or review, and reuse of 2.00.07 for every future mod. The
    completed PLAY check is not re-run (Q3). No cheaper route to the same answers exists.

---

## Anything the critic could not check, and why

- **The PLAY check's live observations themselves** (the refusal, the ~20 s staging, the offer
  line's absence). No camera access per role, and no canonical record exists yet (F1) — taken here
  as the lead's reported owner observation with the plan's specifics (stage delay, warning class,
  UI details) consistent with the T-392-predicted behavior. The critic verifies the *arrangement*,
  not the *observation*.
- **The accept side (stock → mod install) live behavior.** By construction unexercised until the mod
  flash; the plan states this honestly and pre-declares its refusal reading (Q3). Nothing to check
  offline.
- **Full re-execution of the builder and validator suites** (`t402_build_mod.py`, `t402_flashreadiness.py`).
  By role the critic does not re-validate; the builders' self-tests (17/17) and the validators' 26
  checks stand on their own runs, and the critic's read-only cross-checks (hash strings, diff-map
  ranges, matrix rows, read-back words, stale-hash grep) confirm the plan transcribes them exactly.
- **The owner's verbatim scheme-change and PLAY-report text** beyond XHF-612's comments (read) and
  the assignment wording (taken as the lead's record). If a PLAY round report is posted after this
  review, F1 closes on the posting; the lead owns the canonical record.
- **The named residuals** (computed/indirect readers, ROM beyond the held window, Linux/AMP side
  consumers of the version strings, the phone app's comparison policy). Not checkable offline without
  new extraction/measurement beyond this remit; they are carried as the bounded census's stated scope
  and the owner-accepted ROM-leg bound, not hidden gaps.

---

*Offline, read-only. The critic does not fix the plan; the lead answers each point in writing
(accepted and fixed, or rejected with the reason). Unresolved points go to the owner with the plan.*
