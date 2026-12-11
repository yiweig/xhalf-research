# Plan-critic critique — T-379 conditional fix DESIGN as the basis for the eventual build

**Assignment:** the owner's 2026-12-11 direction item 2, third step — evaluate the T-379 fix
**design** (not the bytes alone, but the design *as the basis for the eventual build proposal*):
does the plan ask the right question, rest on checked premises, and can it misread its own
outcome? The ordered stop is design → validation → critique, **no build until the lever-identity
question closes**; the flash itself will be a Tier-3 proposal. This critique therefore gates the
*resting* decision ("let this validated design rest") and names every edit that must land before
a build copy is made.

**Reviewed record (read in full, read-only):**

- `research/patches/T-379-lever-fix-design.md` @ `d5c97ef` (509 lines) +
  `tests/t379-lever-fix-design.py` (109/109 claimed)
- `research/validation/T-381.md` @ `5f240c1` (346 lines) + `tests/t381_slot_semantics.py`,
  `tests/t381_cave_paths.py`, `tests/t381_emulation_mutants.py` (136/136 claimed)
- Linear XHF-615 (T-379), XHF-617 (T-381), XHF-614 (Finding F120), XHF-579 (Finding F118,
  incl. the 2026-12-11 fix requirements and the 2026-12-07 CNEG observation),
  XHF-616 (T-380 lever-identity round package)
- `research/critiques/2026-12-11-f120-promotion-retrospective.md` @ `f6be6b9` (this critic's
  prior F3/F6 — used below as the design's premise obligations)
- Checkpoint 4 (`research/checkpoints/2026-12-11-checkpoint-4.md`), the Research state document
  (`1ddba800-...` 2026-12-11 header), AGENTS.md autonomy tiers / go-pinning / modification-artifact rules

**Mode:** read-only (Linear reads + repository reads). No camera, no live run, no Linear write.
No re-validation, no test re-run (the critic reviews; the validator validates — T-381 already
reproduced 109/109 + 136/136 as a subprocess). This document is the only output.

---

## Verdict: PROCEED WITH CHANGES

The design is **validated as the basis for the eventual build, conditional on the lever identity** —
and the validation is genuinely strong where it counts. The slot reconciliation is the outstanding
item in the whole chain: it refutes a CONFIRMED claim (T-342 §4) *with that claim's own cited
addresses* (the dump reload `ldr r4,[pc,#0x580] @0x406833E0` → `0x40E0F51C` before the
`+0x5C/+0x5E` reads), independently re-derived by T-381 Check 1 with pool arithmetic + capstone,
not by importing T-379's assertions. The one-store semantics is equally well proven: the converter's
buffer reads are exactly `{+0x1A0,+0xC0}`, its `pb` reads exactly `{+6,+0x48,+0x4C,+0x5E}`, so the
brief's `+6/+0x5E` copies are dead and the only required store is `[buf+0x1A0]=0x29` — F118 P7(b)
met with less code than the brief demanded, and the deviation stated plainly (§2.2) instead of
hidden. The cave is the cleanest slack in the image (396 B of slice-tail zeros after
`FUN_40E3824C` ends exactly at `0x40E38274`, outside every indexed range, no literal refs, no
code-scoped branches in) and the mutant gate is now complete (M1b–M6 + the validator's PM1–PM6
patch-side address/base mutants). The conditional structure is honest in the headline places:
the design's title, status header, §6(f) and §8 OQ-2 all say **CONDITIONAL ON L2**, install no
build, and grade "this patch fixes the lever bug" UNKNOWN.

This is **not REWORK** — the mechanism is byte-proven end to end and the surviving unknowns are
named, not assumed. But the design as written **should not be copied into a build proposal without
four statement-level edits** (P1 below). One scope sentence is known-false today (advanced combo),
one recovery table assumes what §4 admits is PROVISIONAL (menu availability), the flash gate on the
update-menu trace is stated in Linear but not in the design where the builder will read it, and the
on-camera outcome matrix — the difference between SUCCESS, expected-Provia, and INCONCLUSIVE — is
deferred without being named as a Tier-3 requirement. None of these is a bytes defect; all of
them are "the owner can misread the outcome" defects, which is exactly this gate's remit. With
those edits applied (one dated pass, no re-validation needed — the bytes do not change), the design
should rest, and a build proposal should proceed **only when the identity closes in favour of L2**
(and, for any flash, only when the update-menu trace also closes).

**The single most important edit:** correct the "advanced keeps stock" scope sentence (design
§2.3 bullet 2 + the §7 advanced-refusal bullet) to the validator's combo truth —
"`fam ∈ set ∧ [pb+0x48]≠0` decodes advanced, not stock" — because it is the one statement in the
design that tells the owner the wrong thing about what he will see on-camera, and because the
build copy would otherwise inherit it verbatim into the Tier-3 proposal and the verification plan.

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. "P1" = must fix before any
build copy; "P2" = must fix before the Tier-3 (flash) proposal; "P3" = hygiene, fix in the same pass.

### P1-1 — The "advanced keeps stock" statement is false for the gate's own pass set (Q1/Q4)

**Evidence.**

- Design §2.3 bullet 2 (`research/patches/T-379-lever-fix-design.md:211-216`):
  > *"The advanced path (`[pb+0x48] != 0`, `[pb+0x4C]` code → indices `0xD..0x28`) is
  > **deliberately out of scope**: such photos keep the stock Provia fallback under this patch."*
- The patch gate (§2.3 items 1–3) tests only `pb!=0`, L1 section `0x413`, and
  `[pb+6] ∈ {0x8000,0x310,0x500-0x503}`. It does **not** test `[pb+0x48]`. A photo with
  `fam ∈ set ∧ [pb+0x48]≠0` therefore **passes** the patch, after which the converter takes the
  advanced path (`bne @0x40561F80`, fam never consulted) and draws the advanced index — not stock.
- T-381 §2 ("Scope correction", `research/validation/T-381.md:148-158`) derives exactly this from
  the converter bytes and grades it "a statement correction, not a safety defect — but the fix
  designer and the owner (OQ-5) must see that the gate's advanced scope is 'decodes iff
  `fam ∈ set`', not 'never decodes'". XHF-615's validated comment (2026-12-11T19:20:13Z) records
  it as a "statement-level correction to fold into any eventual build copy". Design §7's
  "the advanced family is refused by the patch (scope limit)" bullet repeats the same over-narrow
  claim.
- The miss escaped because the test's only advanced case uses `fam=0x1234`
  (`tests/t379-lever-fix-design.py:234` — outside the set, so refusal is trivially correct). The
  `fam∈set ∧ advanced` combination is **nowhere emulated** in T-379's 109 — T-381 corrects it in
  prose only.

**Why it matters.** This is the one design statement that predicts the wrong pixels. The owner
verifying the fix will see an advanced sim where the design promised Provia (or, reading the
reverse, will see Provia where the converter could have decoded advanced) and will misread a
correct draw as a patch bug — or vice versa. It also hides OQ-5's real question: the owner is
not choosing "advanced support: yes/no" but noting that the built gate *already* enables advanced
for the intersecting set whether or not he wants it. A build proposal that copies this sentence
unamended will carry a false success criterion into the flash-readiness review.

**Suggested change (exact edit, before any build copy).**

Replace design §2.3 bullet 2 with:

> *"The advanced path (`[pb+0x48] != 0`, `[pb+0x4C]` code → indices `0xD..0x28`) is not separately
> gated by this patch. A photo with `fam ∈ set ∧ [pb+0x48]≠0` passes the patch gate and the
> converter draws the advanced index (converter-faithful, e.g. `0x100000 → 0xD`); a photo with
> `fam ∉ set` keeps the stock Provia fallback regardless of `[pb+0x48]`. Whether advanced photos
> are in scope is OQ-5; the built gate's advanced behaviour is 'decodes iff `fam ∈ set`'."*

and amend the §7 bullet to: *"the advanced case with `fam ∉ set` is refused (scope limit); the
advanced case with `fam ∈ set` decodes via the converter (validated in prose by T-381 §2; add
one emulation case `make_pb(0x8000, 0x120, p48=1, p4c=0x100000)` → `0xD` to the build-phase
test)"*. The emulation addition is a one-line test at build phase; the prose correction is
required at design phase. The lead answers: accepted, as T-381 already recommends.

### P1-2 — §6(a)/(d) recovery assumes the update menu that §4 admits is PROVISIONAL (Q6)

**Evidence.**

- Design §4 net (`:384-387`): boot CONFIRMED-scoped, update **PROVISIONAL** — "its update half
  remains open". Design §4.3 (`:372-382`) is explicit: "the update *menu/view* chain itself was
  not fully traced ... the validator should treat 'never on the update menu' as unproven until
  the menu path is traced."
- Design §6(a) recovery (`:427`): "**Reflash stock `FPUPDATE.DAT` from the update menu.** H13 ...
  the never-expected backup: it covers a first-stage *load* failure, which this failure is not."
- Design §6(d) recovery (`:430`): "if a bad image were ever flashed, the same rejection applies
  on next boot — **reflash stock from the menu while the first stage still loads**. H13 covers
  the load-failure case."

Both recoveries presume the menu is reachable and unaffected. But (a)'s failure class is *exactly*
the class §4 leaves open: if the patch does dispatch on the update-menu path and hangs or
misbehaves there, the menu is not a safe recovery — H13 is. And (d)'s failure is verifier
rejection ("*no APP init this boot*, T-336 §5"): the update menu lives in the APP, so "while the
first stage still loads" confuses first-stage load with APP init — a rejected APP never reaches
the menu. T-381 §4 already draws the correct line: "the owner's fix requirement (i) needs this
closed **before any flash decision**". The design's §6 table does not.

**Why it matters.** Owner requirement (iv) is "every failure mode named, **with its recovery**".
A recovery that depends on the unproven half of requirement (i) is not a recovery; it is the
same gap stated twice. The owner deciding to flash on the strength of §6(a) would be deciding
that a bad patch is always menu-recoverable, when the design itself says the menu half is open
and the verifier-rejection half is H13-class.

**Suggested change (exact edit, before any build copy).**

Amend §6(a) recovery to: *"**Reflash stock `FPUPDATE.DAT` from the update menu — conditional on
§4.3 closing.** Until the update-menu trace closes, the recovery for a patch that misbehaves on
that path is **H13** (first-stage load-failure class). A power cycle does not fix a flashed
patch."*

Amend §6(d) recovery to: *"Rebuild with the recomputed sum (builder). **If a bad image were ever
flashed, the update menu is unreachable (no APP init) — recovery is H13, not menu reflash.**
H13 covers this load-failure case."*

### P1-3 — The flash gate on the update trace lives in Linear, not in the design (Q2/Q3)

**Evidence.** The design's stop is identity-only: header (`:3-11`) "nothing builds until the
lever-identity question (L2 vs SNAP2) closes"; §6(f) "nothing builds until identity closes";
§8 OQ-3 names the trace as a resolver but states no consequence. The stricter gate lives
elsewhere: XHF-615 validated comment (2026-12-11T19:20:13Z) "Still open before any flash
decision: the update-menu trace (PROVISIONAL) and above all the lever identity (T-380).
**NO BUILD until both close**"; T-381 §4 ("needs this closed before any flash decision") and
§7 ("Once [OQ-2] closes ... OQ-3 is the next gate").

A builder reading the design doc alone — the doc that names every byte range, encoding and
pipeline step (§§3, 5) — correctly infers "identity closes → build → flash", for which owner
requirement (i) is unmet on its second half. The critic's prior F3
(`research/critiques/2026-12-11-f120-promotion-retrospective.md` F3) was precisely this: a
PROVISIONAL dropped from a scope sentence. The design restores the PROVISIONAL in §4 but drops
the *consequence* from the stop.

**Suggested change (two-sentence addition, same pass).**

Add to the design header (after "nothing builds until the lever-identity question closes"):

> *"No flash is authorised until **both** the lever identity (OQ-2) and the update-menu trace
> (OQ-3, §4.3) close. The identity closes the build gate; the update trace closes the flash gate
> (owner requirement (i))."*

and add the same sentence to §4's net. The Linear "NO BUILD until both close" then becomes
*stricter than necessary* for Tier-1 building (which is reversible) but the discrepancy is
removed: the design will then state build-gate and flash-gate separately, and the lead can note
on XHF-615 whether the intended reading is build-both or flash-both.

### P1-4 — No on-camera outcome matrix: SUCCESS / expected-Provia / INCONCLUSIVE are unbound (Q3)

**Evidence.** Design §7 proves **emulation** outcomes only (stock Provia in every case; patched
follows the 7 pairs + 5 early values; fallbacks leave stock). The design correctly says
on-camera behaviour is UNKNOWN (`:10-11`, `:474-479`). What is missing is any statement of what
the owner will be told when he sees:

- the photo's own sim (looks like SUCCESS);
- still Provia (could be patch failure, **or** out-of-scope photo, **or** SNAP2 inert-but-flashed,
  **or** stale/misparsed pb);
- the *previous* photo's sim (stale-pb false success — design names the residual in §6(b)/OQ-4
  but its recovery "stock fallback by construction" does not cover the stale-*passing* case);
- an advanced sim (correct per P1-1, but promised Provia by the current text).

The confounders are all named — SNAP2 (§6(f)), out-of-scope families (§2.3), stale pb (OQ-4),
live-config paths (F120's B/C/D exclusion, joint-conditional on the 2026-12-07 observation **and**
psViewEffect stability) — but never assembled into a reading table. Checklist item 5 requires each
misread case to have "its own pre-declared reading (INCONCLUSIVE, with the reason)". The emulation
fallbacks have that; the on-camera readings do not.

**Why deferral is (partly) acceptable — and what must still be named.** The full verification
protocol (which photo, which sim, what to observe, pre-declared branches) belongs to the Tier-3
flash proposal, a stage that does not exist yet and that will itself go through the plan-critic
gate. Deferring the *protocol* to that stage is correct sequencing. Deferring the *requirement*
is not: without a design-level note, the Tier-3 author can invent a weak protocol (one photo,
one press, "it showed Classic Neg → fix works") that cannot separate intended success from
stale-pb coincidence or a live-config path that happens to match the photo. The 2026-12-07
discriminator (CNEG current + CNEG photo → Provia in review, correct in playback) is the model:
it separated live-config from record by making them agree and watching review still default. The
verification needs the same structure, plus a second-photo control for staleness.

**Suggested change (design-level requirement note, not a protocol — same pass).**

Add a §8 OQ / handoff note (suggested §8 OQ-7 or §9 "Verification requirements for any Tier-3
proposal"):

> *"Any Tier-3 flash proposal for this design must pre-declare, before the go: (1) the
> verification photo(s) with the MakerNote families `[pb+6]`/`[pb+0x5E]` confirmed in-scope
> (see §2.3 as corrected by T-381 §2); (2) a **two-photo sequence** with different sims back-to-back
> (separates intended success from stale-pb); (3) a **live-config ≠ photo-sim** case (separates
> the fix from the B/C/D live-config family); (4) the readings: in-scope photo + L2-confirmed +
> own-sim → SUCCESS; in-scope photo + still Provia → patch-failure reading for that case;
> out-of-scope photo (or SNAP2-confirmed) → expected Provia, no conclusion (INCONCLUSIVE for
> the patch). A single-photo own-sim observation is INCONCLUSIVE by construction."*

This does not build or flash; it makes the design's deferral *explicit and bounded* instead of silent.

### P2-1 — The PB-race row splits wrong: parse-failure vs stale-passing (Q6)

**Evidence.** Design §6(b) (`:428`) shows parse-before-draw is impossible to fail for the
parse-vs-draw order (`BL 0x404470BC @0x4041C984` precedes draw `BL @0x4041CD7C`; failed parse
zeroes `+6/+0x5E` → family gate fails → stock). It then appends: "Stale-pb from a previous
photo is the residual class the bytes cannot exclude (the slot is a single global); §8 names it."
Recovery: "Stock fallback by construction; reflash if the fallback itself is doubted."

T-381 §6 concurs ("Stale-`pb` remains the residual class the bytes cannot exclude ... live
observation would settle it", OQ-4). But T-381's check 6 PASS understates the same point: a
stale pb that *passes* the family gate does not fall back to stock — it draws the **previous
photo's sim**, which is indistinguishable from a one-photo SUCCESS (P1-4). The row's two
sub-cases have opposite outcomes (correct fallback vs wrong icon) and opposite verification
needs (none vs two-photo control), yet share one recovery line. Owner requirement (iv) demands
each failure mode *with its recovery*; "reflash if doubted" is a recovery for the second
sub-case only, and it should say which.

**Suggested change (at build phase at the latest; preferably in the P1 pass).**

Split §6(b) into (b1) parse-failure → stock (recovery: none) and (b2) stale-passing → previous
photo's sim shown, **not** stock (recovery: reflash stock; detection: the two-photo sequence in
P1-4). This is a one-row edit to §6, no bytes change. OQ-4 then becomes what it should be: the
*measurement* of (b2)'s frequency, not the name for the failure mode itself.

### P2-2 — The writer domain for the early families is unchecked; verification photos cannot yet be chosen (Q4)

**Evidence.** The widened gate `{0x8000,0x310,0x500-0x503}` is converter-faithful (T-381 Check 2
PASS, OQ-1 answered) — but only in the direction "if the converter reads these values, these are
the indices". Whether tag `0x1003` ever *contains* `0x310/0x500-0x503` in stills from this camera
is, by the design's own OQ-1 resolver (`:487`) and T-381 §2 ("if early-arm values never occur in
stills from this camera the widened gate is harmless dead code"), unchecked. The still parser
writes the tag's *content* verbatim (`0x1003 → pb+6`); the content domain is a writer property,
not a converter property.

**Why it is P2, not P1.** Patch correctness does not depend on it: if the values never occur,
the widened gate is dead code; if they do, the literal gate would have left them Provia. Either
way the built gate is correct. What depends on it is *verification*: the owner cannot currently
be told "take a photo in sim X and expect index Y" for the early families, because sim→family
mapping is unwritten. T-381's behavioural scope ("fixes the 0x8000 family's 7 pairs plus the 5
early families") is complete as an emulation table and incomplete as a shopping list.

**Suggested change (build-phase prerequisite, state it now).**

Add to the P1-4 handoff note: *"Before the Tier-3 proposal names verification photos, derive
the MakerNote writer domain for tags `0x1003`/`0x1401` (which film sims produce which families)
from the writer bytes or from a small set of owner photos with forced sims; if no writer output
produces the early values, verification covers the `0x8000` families primarily and the early
arms remain emulation-proven only. State which."* This is an offline check plus, at most, a
handful of owner photos — cheap, and it prevents the Tier-3 author from guessing.

### P3-1 — Count arithmetic: §7 sums to 97, the design's word-count sums to 31 (Q1 hygiene)

**Evidence.**

- Design §7 group headers: 28 + 19 + 13 + 31 + 6 = **97**, labelled **109 PASS** (`:438-472`).
  T-381 §5 ("Design §7's group counts sum to 97, not 109; cosmetic") concurs. The subprocess
  reproduction (109/109) proves the total; the grouping misallocates ~12 checks. The test file
  itself has 73 `check(` call sites, expanded by loops to 109 actual checks
  (`tests/t379-lever-fix-design.py`) — the prose groups do not correspond to the code's loops.
- Design §2.5/§0/§3.2: "29 patch instructions (plus the relocated word and branch-back; **30
  words**, 120 B total)" (`:237`) and "relocated word + **29-word patch** + branch back" (`:43`,
  `:302`). 1 + 29 + 1 = 31, not 30. The test's ground truth is exact: **30 words total** =
  relocated (word 0, `0xE5943000`) + 28 logic words (words 1–28, the `exp_words` list of 29
  *including* the relocated word) + branch-back (word 29). `words[:29] == exp_words` proves it.
  The builder's byte range (§5: cave 120 B / 30 words) is correct in both; only the prose count
  is off by one.

**Suggested change (same pass as P1-1).** Recount §7 against the test's actual loop-expanded
checks (or drop the per-group numbers and state the total + the four claimed properties each
group covers); change "29-word patch" to "28-word patch + relocated word + branch-back
(30 words total)". Neither changes a verdict; both prevent the build copy's flash-readiness
diff ("every changed byte against the declared ranges") from being reconciled against a 31-word
prose count.

### P3-2 — The cave discipline omits its executability evidence (Q6 note)

**Evidence.** Design §3.2 lists six cave properties (outside indexed ranges; all-zero; no
literal refs; no code-scoped branches; after the boot blob; size unchanged) and states the blind
spot ("a runtime-computed jump into the padding cannot be excluded"). Nowhere does the design
cite that the cave is *executable*: the site is in section `0x404` while the cave is in section
`0x40E`. T-381 §3 verifies pb's L1 arithmetic (`0x413 → 0x41315406`) but not the cave's section
descriptor either. The held live map in fact covers this: `L1[0x40E] = 0x40E15406` with XN bit4=0
(same `0x5406` low half as the code sections `0x404`/`0x405`/`0x413`, all executable per
T-319's "all 1024 are marked executable"), and the cave is the APP image tail — code fetched from
there is no more surprising than the last indexed function ending at the cave start. The omission
is therefore documentation, not safety: the bytes are executable on the live map.

**Suggested change.** Add to §3.2 discipline (vi): "executable on the held L1 map
(`L1[0x40E]=0x40E15406`, XN=0, same descriptor class as the code sections); validator re-checks
the descriptor over the built image". The validator's cave scans then have the XN class of their
own.

---

## Per-question verdicts (the assignment's Q1–Q7)

**Q1 — Premises: does every load-bearing claim rest on validated bytes or carry honest scope?
Verdict: PASS with P1-1 (advanced scope).**

Checked and passing: the slot reconciliation (T-381 Check 1 PASS — converter deref
`0x40E0F514+8=0x40E0F51C` and still-parser base both CONFIRMED; T-342 §4 split REFUTED by its own
dump reload — this critic's prior F6 is discharged and validated); the copy-set derivation
(marker-only, Check 2 PASS, whole-body buffer-read scans independently re-derived by T-381 with
own transcription); the cave mechanics (Check 3 PASS CONFIRMED-scoped — 396 zeros, index clearance,
literal census, code-scoped + unscoped branch scans with the 4 data hits enumerated and proven
data); the boot separation (Check 4 CONFIRMED-scoped, index-only scope stated); the mutant gate
(Check 5 PASS — 109/109 reproduced, M1b–M6 audited, PM1–PM6 added patch-side and biting); the
failure-mode/delivery statements (Check 6 PASS in form — parse-before-draw order verified, byte
ranges complete, UPD/header separation stated). Honest scopes carried: lever identity UNKNOWN
(OQ-2), update menu PROVISIONAL (OQ-3), staleness residual (OQ-4), advanced-mapping transcription
limit (OQ-6 — 4 plain immediates, disclosed in design §7), VA mapping PROVISIONAL (inherited,
stated in both design and validation — all CONFIRMED grades conditional on it, a residual the
project has long carried, not new here). Owner corrections carried: P7(a) never-`+0x5C`
(dead-gate mutant M1b proves stills always write `+0x5C=0`), P7(b) `0x29` preset, requirements
(i)/(ii) quoted and addressed (§§4–5), the 2026-12-07 observation used as evidence where the
design leans on it ("normal playback is correct (owner observation)", §1.4 — labelled as such).
The prior critique's F3 (update PROVISIONAL) is honored in §4; F6 (slot) is resolved in §1. The
one premise that fails is P1-1: the advanced combo is asserted as stock where the bytes say
advanced — a premise *about the gate's own pass set*, not a missing trace. Nothing else is
assumed beyond the record.

**Q2 — The conditional structure: bound everywhere a reader could act? Verdict: FINDING (P1-3).**

Where it is bound, it is well bound: the design title ("DESIGN ONLY: the conditional ... fix"),
the status header (NO BUILD / nothing created under `build/` / on-camera UNKNOWN, `:3-11`), the
conditional basis paragraph (asymmetric record: T-342 §2.3 leans SNAP2, T-376/T-378 direct-call
only on L2, `:14-19`), §6(f) (inert-but-flashed → design dead, re-site not patch-over), §8 OQ-2
(NOBUILD condition), the handoff ("No build has been performed and none is authorised",
`:506-507`), the test header ("DESIGN ONLY, no build", `tests/t379-lever-fix-design.py:2`),
and both Linear records (XHF-615 title CONDITIONAL ON L2; XHF-617 verdict conditional; the
leads' "NO BUILD until both close" comment). No reasonable reader can mistake this for a build
authorisation. The gap is narrower but real: the design's stop names **one** gate (identity)
while Linear's stop names **two** (identity + update). A builder acting on the design alone
could build after the identity closes while requirement (i)'s second half is still open (P1-3).
The NOBUILD stop is therefore unambiguous about *not building now* but ambiguous about *which
closings unblock which stages*. Fix: the two-sentence stage-gate addition in P1-3. No other
action-truncation risk: the design contains the full byte spec (§§2–3, 5) — that is its purpose
as the build basis — but every byte-spec section is downstream of the header stop, and T-381
repeats the condition in its own verdict.

**Q3 — Outcome misreading: SUCCESS vs FAILURE on-camera; SNAP2 no-op; update never closing?
Verdict: FINDING (P1-3 + P1-4).**

The design states both emulation outcomes with their fallbacks, and it states the SNAP2
consequence without hedging: "If the physical lever produces SNAP2, this patch changes a draw
the lever never triggers — the bug remains, and the patch is inert-but-flashed" (§6(f)); "If the
lever produces SNAP2, this design's site is wrong and the fix must be re-sited" (`:18-19`);
"this patch fixes the lever bug UNKNOWN (conditional on L2)" (§8 grades). A SNAP2-confirmed
outcome is therefore pre-read correctly: still Provia after flashing means "wrong site", not
"mechanism broken".

What the design does **not** state is the on-camera reading table (P1-4) and the update-trace
consequence (P1-3). The eventual verification protocol — which photo, which sim, what to
observe — is **deferred**, and deferral *is* acceptable at this stage: the protocol belongs to the
Tier-3 proposal, which will itself be design + validation + critique gated. What is not
acceptable is deferring the *requirements* (two-photo control, live-config mismatch, in-scope
pin, four pre-declared readings) without naming them in the design, because the Tier-3 author
will otherwise have no bounded basis for the protocol. If the update trace never closes, the
design as written has no stated answer; the answer (per T-381 §4 and owner requirement (i)) is
**no flash**, with H13 — not the menu — as the recovery for the update-path failure mode. That
consequence must be in the design, not only in the validation. Until P1-3/P1-4 land, a reader
can misread: (a) still-Provia with an out-of-scope photo as patch failure; (b) one-photo own-sim
as SUCCESS; (c) identity-closes as flash-unblocked.

**Q4 — The OQ-1 behavioural scope: stated so verification can be planned; still-Provia families
named? Verdict: FINDING (P1-1 + P2-2).**

The scope is *tabulated* — design §2.3 (family set + early-arm indices) and §7 (7 pairs →
indices 2/1/3/7/5/6/4; 5 early values → `0xC`/8/`0xA`/9/`0xB`), distilled by T-381 §2 into a
clean gate-variant table (brief `0x8000`-only would fix 1 family; the design's 6-value set fixes
all 6 converter-decoded families). The curve is T-381's: "per the converter's bytes the widened
gate is correct ... if early-arm values never occur ... harmless dead code; either way the built
gate must match the stated gate." As an *emulation* scope, this is complete.

As a *verification-planning* scope it has two holes. First, the advanced hole (P1-1): the current
text promises stock where the converter will draw an advanced index for `fam∈set ∧ advanced≠0`.
Second, the writer-domain hole (P2-2): the early families' occurrence in this camera's stills is
unchecked, so the owner cannot be told which sim to shoot to test them. The families that still
show Provia after the fix are: **fam 0/other/unmatched bitfield** (incl. the `0x0000` ambiguity —
design §2.3 bullet 4, correct) and **fam∉set regardless of advanced state** (correct in the
current text); the families that show advanced (not Provia) despite the "out of scope" label
are **fam∈set ∧ `[pb+0x48]≠0`**. The design names the first two; the third is the P1-1 error.
Once corrected, the three-part list *is* the verification plan's scope — the Tier-3 author then
only needs the writer domain (P2-2) to turn families into sims.

**Q5 — The minor corrections: apply before any build copy, or safely deferrable?
Verdict: BOTH before the build copy (P1-1 + P3-1).**

Suggested exact edits are given in P1-1 (advanced sentence + §7 bullet) and P3-1 (§7 recount +
word-count). Neither is safely deferrable to "build phase" if "build copy" means anything more
than a raw byte patch: the build phase's outputs (built image + flash-readiness review + Tier-3
proposal) are where the owner first reads the scope claim, and a false scope inherited there
becomes a wrong success criterion. The advanced correction is therefore a **pre-build** edit; the
count arithmetic is a **same-pass** edit (cosmetic in isolation, but the flash-readiness byte-diff
reconciles against the prose count, and fixing one without the other leaves the doc half-corrected).
The one-line emulation addition for the combo case (`make_pb(0x8000, ..., p48=1, ...) → 0xD`) is
properly a build-phase test addition; the prose it proves must be corrected now. No re-validation
of the bytes is needed for either edit — they change statements, not bytes.

**Q6 — Failure-mode honesty: is any (iv) failure mode missing at DESIGN time?
Verdict: FINDING (P1-2 + P2-1).**

The four named cases in the assignment are substantively honest: corrupted-arm (still boots;
menu reflash; H13 backup; power cycle does not fix — persistent, stated plainly — `§6(a)`);
PB-race parse order (parse precedes draw in the arm's own sequence; failed parse zeroes → stock —
`§6(b)`, verified in T-381 §6); wild-pb (null refused before deref; section check before any
`[pb+...]` deref; in-section garbage fails family → stock — `§6(c)`, the fault-bounding order
is correct and mutant-proven PM4); verifier-miscompute (rejected at APP load, no APP init —
`§6(d)`, T-336 §5). The cave risk (e) with builder fail-closed + full byte-diff is the right
discipline; wrong-site (f) is stated.

Missing / misstated at design time: **(i)** the menu recovery for (a) and (d) assumes the
PROVISIONAL update path and presumes APP init where (d) produces none (P1-2) — the recovery for
those cases is H13 and must say so; **(ii)** the stale-passing sub-case (wrong sim, not stock)
is folded into a "stock fallback by construction" recovery that does not cover it (P2-1) — it
needs its own row with its own recovery and detection. Everything else (v) the checklist asks
about — early-firing trigger, full buffer, stale value, timer, host bug, always-succeeds
emulator — is **N/A to a flashed APP patch** in the form listed (no trigger, no host, no buffer
fill beyond the arm's own memset/copy), and the design correctly relocates those concerns to the
emulation's stated limits (§7 "What emulation does not prove"). The L1-descriptor-at-runtime
limit and the runtime-computed-jump blind spot are named where they belong (§7, §3.2).
So the answer to (iv) is: the *list* is near-complete; the *recoveries* for (a)/(d) and the
*split* of (b) are not yet (iv)-complete at design time.

**Q7 — The gate question: let the validated design REST and later build, with what edits first?
Verdict: REST, then build on identity — with P1 edits first (PROCEED WITH CHANGES).**

This critic would let the design rest as ordered. It asks the right question (the cheapest fix
that makes the firmware's own converter run on the photo's own struct, with stock fallback on
every doubt), rests on checked premises (slot, copy-set, cave, mutants — all byte-derived, all
independently re-derived), and — once P1 lands — cannot misread its own outcome (SNAP2 inert,
out-of-scope Provia expected, one-photo SUCCESS inconclusive, stale controlled). The design's
strongest sections are exactly where a future builder needs strength: §1 (slot derivation) and
§3 (cave discipline). Its weakest are §4.3 (update PROVISIONAL — honestly graded, not closed)
and the §2.3 gate-shape deviation (OQ-1 — now answered by T-381 but mis-prosed for advanced).

**Edits required before the owner ever sees a build/flash proposal** (in order):

1. **P1-1** advanced correction + **P3-1** counts (dated pass on the design doc; no re-validation).
2. **P1-3** two-sentence stage gate (identity closes build; identity + update close flash).
3. **P1-2** recovery corrections for §6(a)/(d) (menu-conditional / H13-actual).
4. **P1-4/P2-1** verification-requirements note + §6(b) split (so the Tier-3 proposal inherits
   a bounded protocol, not a blank page).
5. **P2-2** writer-domain check (offline; gates the Tier-3 photo selection, not patch correctness).
6. Update-menu trace closure (OQ-3) — **before any flash decision** (T-381 §4: "the bounded trace
   above is not the closer"). This is the one pre-flash blocker that is not a doc edit.
7. Flash-readiness review on the exact built hash (the standing pipeline prerequisite:
   stock round-trip proof first, verifier recomputed and re-verified over the built image,
   full byte-diff vs declared ranges) + Tier-3 go.

Nothing here is a blocker to **resting** the design. If the identity closes against L2 (SNAP2),
the design is dead by its own §6(f) and "must be re-sited, not patched over" — that is a
correct pre-declared outcome, not a critique failure.

---

## Checklist (plan-critic, items 1–10)

1. **Premises against the record — FINDING (narrow, P1-1).** Every other load-bearing fact is
   still true in the record and correctly scoped (slot CONFIRMED; T-342 §4 REFUTED; cave
   CONFIRMED-scoped; boot CONFIRMED-scoped / update PROVISIONAL; lever UNKNOWN; VA mapping
   PROVISIONAL carried). The advanced-scope premise is the exception: it asserts a fallback where
   the converter bytes assert a decode. No other already-answered route is re-asked. The
   prior critique's F3/F6 are discharged (F6 validated; F3 honestly carried as PROVISIONAL).
2. **The state the experiment runs in — PASS (conditional).** For a design there is no live
   state to occupy, but the design correctly states the state it *requires*: the `MSG_KEY_L2`
   arm in normal UI operation (not boot, not update-menu per the open trace, not USB mode —
   per the T-346 lesson that per-view structures do not exist in USB mode, the arm is UI-message
   code reached only after dispatch). The trigger (lever → L2) can fire only if the identity is
   L2 — correctly UNKNOWN, correctly gated. The future verification state (owner at camera,
   battery, not USB) is not stated in the design because no verification is yet proposed; P1-4
   requires the Tier-3 to state it.
3. **Conclusions vs evidence — FINDING (P1-1, P1-4).** Offline conclusions follow from what
   emulation observes (stock Provia reproduced; patched follows 7+5; fallbacks leave stock).
   The design claims no more on-camera (UNKNOWN, §7). The on-camera conclusions that a future
   round *would* draw are not yet bound to their alternatives: a single own-sim observation is
   claimed (by implication) as SUCCESS where stale-pb and live-config paths are still open;
   still-Provia is not bound to the out-of-scope/SNAP2 readings. Named in P1-4.
4. **Controls and observation windows — PASS (with note).** The emulation carries the correct
   control (stock draw Provia in every case, same buffer, same pb). The `+0xC0` neutrality
   control and the mutant controls are present. Observation-window / "clean watched long enough"
   is N/A to a static design; for the future on-camera round the control is the two-photo
   sequence (P1-4), which the design must require now.
5. **Misreadable outcomes — FINDING (P1-4).** Emulation misread cases (full buffer — the 0x1E copy
   cannot reach `+0x1A0`; stale value; timer — none operative for a flashed patch) are closed by
   bytes. On-camera misread cases (SUCCESS by staleness/coincidence; still-Provia by scope/site;
   advanced misread by P1-1) are named in the record but not given pre-declared INCONCLUSIVE
   readings in the design. P1-4 supplies them.
6. **Harness and emulator assumptions — PASS (with the advanced-coverage note).** No Failure X114
   class failure: the validator re-derived every load-bearing claim with own decoders/scans/
   transcriptions rather than importing the design test, and the design test uses a second
   decoder (capstone over clang-assembled bytes) plus exact-word matching. The emulator models
   the converter from its bytes; the one disclosed transcription limit (4 plain-immediate
   advanced values) does not touch the non-advanced claims (T-381 §5). The test's advanced
   coverage gap (only `fam∉set ∧ advanced`) is the P1-1 escape hatch — a harness *coverage*
   gap, now stated, fixable with one case at build phase. CodeSentry (Finding F119) is correctly
   not modelled for a flashed patch (boot-ordering: loader copies APP, then programs the monitor);
   a flashed cave is not a RAM code-write. Exclusive access / memory-type / interrupts / caller's
   mode are N/A to a straight-line in-arm patch that preserves AAPCS and writes no `BL`.
7. **Hidden callers and runtime dispatch — PASS (CONFIRMED-scoped, honestly stated).** The cave
   and window negatives respect the D1 lesson: code-scoped scans indexed-only, unindexed slice
   excluded, data words excluded in the design and *enumerated* by the validator (4 unscoped
   hits, all data, all outside indexed ranges — the strongest form of the argument this technique
   can give). The dispatcher/boot negatives carry the same qualifier. The patch's own blast
   radius is one arm (no other caller of the buffer is affected) — correctly implicit. Runtime-
   computed jumps cannot be excluded from bytes and the design says so (§3.2). No "cold/unreachable/
   0 callers" claim is made beyond its scope.
8. **Tier and rules — PASS.** The design is Tier 0 (offline, no build, no camera, no Linear write)
   and respects every standing rule: no vendor ops, no COLDDATA writes, no 0x1027 window writes,
   UPD and NAND header untouched, F117 pipeline + stock round-trip proof named as prerequisites,
   go-pinning N/A (no live), nothing left armed (it is a flashed image, not a hook), protected
   regions intact, prohibited repository unused. The eventual build is correctly classified
   (Tier 1 into `build/`), the flash Tier 3. The `.brn` rule has no design-time application (no card
   is involved); the Tier-3 plan must carry the pre-flight guard and attestation as for any flash.
9. **Failure modes and recovery — FINDING (P1-2, P2-1).** As detailed in Q6: the *existence* of
   the mode list is good (persistent-patch honesty — "power cycle does not fix"; disable-by-
   reflash-only stated plainly in §2.5), but the recoveries for §6(a)/(d) presume the open
   branch and §6(b) folds two opposite outcomes into one recovery. Nothing is irrecoverable by
   *none* of power-cycle / battery-pull / menu-reflash / H13: boot is unreachable by this patch
   (CONFIRMED-scoped), the worst credible is a lever-press hang recoverable by battery-pull +
   menu reflash (or H13 if the update path is hit) — but the design must *say* that, case by case,
   which is the P1-2 edit.
10. **Cost — PASS.** The design is the cheapest correct fix in the record: one guarded store
    (tens of cycles) in a 120 B cave, no copy set, no new failure mode on the stock path, no
    larger relocation. No cheaper way to the same answer exists offline; the lever-identity
    question (the design's only blocker) has its own cheapest resolver already in flight (T-380's
    proven-instrument read of `[P+0x6C]` with the owner's positive control in the same sitting —
    no new payload class). A hand check cannot settle the bytes.

---

## What the design gets right (stress the strengths)

- **The slot reconciliation is a model correction.** Refuting a CONFIRMED finding with its own
  citations — the dump's `r4` reload read back as a *different* slot by T-342 §4 — and then
  proving the fix reads the converter's actual slot at draw time (with the owner-observation
  corroboration labelled as such) is exactly the "attack the plan before it costs anything"
  discipline. Validated independently; the prior F6 is closed.
- **The copy-set correction makes the fix smaller and safer.** Discovering the brief's
  `+6/+0x5E` copies are dead (the converter reads `pb` directly, whole-body scan) and shipping
  only the marker store is the opposite of padding a patch to match a spec. The deviation is
  flagged for the validator to attack (§2.3/OQ-1) and T-381 confirms it — including the
  uncomfortable part (the brief's literal gate contradicts its own early-arm requirement).
- **Cave discipline is the cleanest slack argument in the image.** Zero-filled, index-clear,
  literal-clear, branch-clear (with the 4 data hits enumerated), after the boot blob, size-
  unchanged, builder fail-closed, full byte-diff on the built image. The blind spot is stated
  in the same paragraph as the result.
- **Conditional honesty is structural, not decorative.** Title, header, §6(f), §8 grades, test
  header, Linear title and both handoffs all carry the L2 condition and grade the end-to-end
  claim UNKNOWN. The SNAP2 lean is carried (the record is not symmetric) instead of being
  presented as a symmetric 50/50 — this critic's prior F5, honored.
- **The stock fallback is the firmware's own.** No new failure mode on the stock path, flags
  clobbered only where no stock reader exists, live registers untouched (write-set `{r0,r1,r2,ip}`
  proven from encodings, plus the relocated `r3` correctly separated), `lr` never written.
  The fallback path performs no store and returns to `0x4041CD54` with stock state.

## Anything the critic could not check, and why

- **Test re-execution (109/109, 136/136).** Deliberately not re-run: the critic reviews, the
  validator validates. T-381 reproduced 109/109 as a subprocess and the lead reproduced 136/136
  (XHF-617); the test *code* was read in full (the advanced-coverage gap and the word-count
  forensics above are from reading, not from running). If a future reader re-runs and finds a
  different total, P3-1 should be re-read first.
- **The live L1 descriptors at runtime** (critic has no instrument for them as a static reviewer;
  the held `l1-map-complete.json` is live-captured evidence, Finding F99, reused correctly by
  both design and validation). Cave XN (P3-2) is read from that held map, not from a new capture.
- **The update-menu view/message chain** — explicitly not traced (PROVISIONAL). The critic did not
  perform it (that is OQ-3's work, and T-381 already states what closing requires). The P1-3
  finding is about the *consequence* of the gap, not about re-litigating the bounded trace.
- **The T-342 §4 bytes beyond the dump reload, and T-376/T-378 §§1–2** — accepted via the
  validator's independent re-derivation (Check 1) rather than re-disassembled here. The critic's
  check is that the refutation is *byte-cited* (reload address, pool values, read sites), which
  it is in both design §1.3 and T-381 §1.
- **Other Linear documents beyond Research state** were not dumped (per `docs/linear-mcp-workflow.md`
  orientation discipline). Filtered sets (XHF-615/617/614/579/616) were the scope.

---

*Plan-critic, read-only. Report committed by the critic; the lead answers each finding in writing
(accepted and fixed, or rejected with the reason); unresolved points go to the owner with any
eventual Tier-3 proposal.*
