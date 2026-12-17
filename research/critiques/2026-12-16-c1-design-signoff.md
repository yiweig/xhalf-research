# Plan-critic design-signoff review — the C1 lever/PROVIA fix, complete design package (2026-12-16)

**Role:** `plan-critic`, fresh context. **Date:** 2026-12-16. **Mode:** read-only review
outside this file; Linear read-only; no camera, USB, live work, build, or Linear writes.
**Mission:** the design-signoff gate — the validator checked the design is *right*; this
review checks the package asks the right question, rests on checked premises, its claim
structure is complete enough for a build decision, and the build-gate sequence can't be
misread.

**Package under review (all commits verified in-repo):**

- T-453 re-site map `research/disassembly/T-453-snap2-resite-map.md` @ `6d8a51e`
  (170 PASS) — Linear XHF-699.
- T-454 ordering map `research/disassembly/T-454-osd-ordering-map.md` @ `396bc16`
  (427 PASS) — XHF-700.
- T-455 design (folded final form) `research/patches/T-455-c1-design.md` @ `bc5ff82`
  (76/76 emulation) — XHF-701. Site `0x4020F76C` → 53-word cave `0x40E38274`
  (212 B) + site word = **216 B total**, 184 B pad remainder; gate screen `0x2050`
  + `pb!=0` + section `0x413` + family set + `0x886==5`; marker `[sp+0x1A0]=0x29`;
  `PB_DrawFilmSimuFilter(1,scratch)`; stock tail on every refusal; write-set
  `{r0,r1,r2,ip}`; 440 B frame vs 3840 B thread stack; `lr` push/restore.
- T-456 validation `research/validation/T-455.md` @ `7e31a42` + delta-close @ `ba56f35`
  (all five PASS, fold adjudicated FOLD-IN, suite re-pinned 25/25) — XHF-702.
- Route issue XHF-652 read in full (lever-fix arc comments T-448 → T-451 → T-453 →
  T-454 → T-455 → T-456); Research state document oriented (2026-12-16 header);
  checkpoint 4 read; prior narrowing records re-read (T-448/T-449 closure,
  T-379 design + §9 protocol, T-402 flash-plan framing; AGENTS.md autonomy tiers +
  modification-artifact rules).
- Four task reports + their Linear threads read; T-448/T-449, T-379, T-402 Rev-4
  sign-off format checked for the standard this package will be judged against.

**Verdict: EDITS REQUIRED (narrow list E1–E5 below).** The design's mechanics stand
(validator all-five-PASS + delta-close in the final 216 B form); no re-derivation, no
re-emulation, no bytes change. But the package as written states its residuals'
closers and its build chain in ways that will be misread — R1's closer is sequenced
impossibly, the freshness premise the whole fix rests on is assumed rather than
mapped and has no verification protocol to separate stale from success, the
shared-screen judgment is framed as settled, and the stated chain drops the
RAM-test's own Tier-3 cycle. The lead applies E1–E5 in writing (Tier-0 text +
stated build-chain conditions); **the build gates do not open until they land**.
No live work is licensed by this review.

---

## Findings (ordered by severity)

### E1 (blocking) — R1's closer is sequenced impossibly; the record contradicts itself on when R1 closes

**Evidence.** The T-455 header still says, verbatim: *"one residual is carried
(R1 layer visibility), closed by the owner's free screen observation **before any
build** (§3)"* (T-455 l. 8); §3's closer is *"the owner's screen observation with
a canonical CNEG/AR photo on the review screen — confirm the icon is the photo's
sim and that no leftover pixels/ghosting from the omitted bands appear"*
(l. 130); §7 repeats it: *"closed by the owner's **free screen observation**
(canonical CNEG/AR photo, review screen, his eyes: icon correct + no ghosting)
**before any build**. If R1 fails, C1 is dead as drawn"* (ll. 231–234).

That closer cannot run before any build. Ghosting is a property of the *patched*
draw (the omitted `0x13..0x10` bands leaving stale pixels in per-layer
framebuffers, T-455 §3, T-456 V2). A free observation on the **stock** camera
shows only the stock draw, which writes all six bands — it cannot observe what
C1 omits. The validator says this correctly: *"the observation-first path cannot
close R2 as designed… The owner observation is needed only for R1 ghosting
(**patched draw**) — one combined RAM-test + observation sitting, not two free
pre-build observations"* (T-456 §3.3), and the delta-close repeats: *"the one
carried residual for the owner's observation (canonical CNEG/AR photo: icon
correct + no ghosting on the patched draw, **at the combined RAM-test sitting**)"*
(T-456 §8). The design's own §4 agrees: *"one combined RAM-test + observation
sitting"* (T-455 l. 150).

So the same package promises R1 closes (a) for free, before any build, on stock
eyes, and (b) only on a patched draw in a combined RAM-test sitting. (a) is
false. If the lead presents (a) to the owner, he will spend a free observation,
see a correct stock icon, and record R1 closed — the exact misread the
plan-critic gate exists to prevent — and the subsequent RAM test will be treated
as a formality. The brief's own phrasing ("closable by the owner's free ghosting
check and/or the RAM test") trades on the same ambiguity: "free" is only true for
the stock look, which closes nothing.

**Suggested change (required).** Strike the "before any build" closers in the
header, §3 closer line, and §7 verdict. Replace everywhere with the validator's
sentence: R1 closes live, on the patched draw, at the combined RAM-test +
owner-observation sitting (patch-payload build → validation → critic → Tier-3 go
→ observation), before the mod image build. Add one explicit sentence to §3 and
§7: "A stock-camera free observation cannot observe ghosting and closes nothing;
it is not a substitute for the RAM-test observation." Carry the corrected
sequencing into the failure table (row (a)) and into whatever sitting-2 plan
later quotes this design — the phrase "free observation closes R1" must not
survive in any downstream document. No bytes change.

### E2 (blocking) — The freshness premise is assumed, and no protocol separates stale from success

**Evidence.** The fix's central claim — C1 draws *"that photo's actual film sim"*
(T-455 §2, §6) — assumes that at the review draw, `pb=*(0x40E0F51C)` holds the
*reviewed* photo's parse (`[pb+6]`/`[pb+0x5E]`). For the L2 path this had an
earned order proof: `BL 0x404470BC` (open/parse) @`0x4041C984` precedes the draw
`BL` @`0x4041CD7C` in the arm's own sequence (T-379 §2.1, §6(b1)). For the SNAP2
path the record maps the *draw* chain (screen entry → `DrawPreviewInfo(1,4,0)` →
event → `ViewRealTimeThread` → `DrawPreviewInfoEx` → `0x4020F70C` → `0x402093CC`,
T-453 §3) but **no parse-before-draw order for ViewSnapOneHold**: T-453 never
traces a file-open/parse ahead of the preview-info draw, and the snapshot-design
negative still stands — T-375 found *no held-byte evidence of a post-parse review
open on the SNAP2 path* (checkpoint 4 §1.6). T-451's PB-block evidence
(family `0x8000`/bitfield `0x0800` live) was captured in the capture/snap flow,
not as a lever-press parse; baseline==post proves nothing about parse timing.
T-454 §7 therefore states the post-capture assessment as *"the reroute draws that
photo's actual film sim"* because `pb` holds the just-parsed photo *there* — but
that proves freshness for the post-capture entry, not for the lever review of an
older photo, where `pb` may hold an earlier parse (T-448 G1's premise: the slot
is never cleared per-draw and stays passing across contexts — validated by
T-449 V1, "the default state").

The consequence is a missing verification protocol. T-379 §9 exists precisely
because *"a single-photo own-sim observation is **INCONCLUSIVE by construction**
(stale-pb and live-config coincidence remain open)"* — it requires a two-photo
sequence with different sims back-to-back plus a live-config-mismatch photo, with
verification photos' MakerNote families confirmed in-scope before the go, and
pre-declared readings including *"the wrong sim shown → stale-passing, not
SUCCESS and not stock"* (T-379 §6(b2), §9). C1 has **no equivalent**: §3's closer
is a single canonical photo (icon correct + no ghosting is precisely the
observation T-379 grades INCONCLUSIVE); there is no two-photo requirement, no
in-scope confirmation requirement, and no pre-declared stale reading. The
advanced divergence compounds it: PB index `0xD..0x28` → leaf band-only (no
icon) vs `>0x28` → no draw at all (T-455 §4) is *not* T-379's "(iii) out-of-scope
→ still Provia, expected"; it is a behavior T-379 never had, and any downstream
sitting-2 plan that inherits T-379's §9 table verbatim will misgrade a band-only
draw as a wrong-sim failure or, worse, a success. The design calls this
*"converter-faithful"* — true of the converter, but it is a regression against
stock's always-icon in the review context for those photos, and the owner is
never asked to accept it.

**Suggested change (required).** Do not change the bytes. Add to the design (or
to the pinned build-chain conditions below) a protocol-shape requirement that
travels into the RAM-test session card and the sitting-2 plan, carrying T-379 §9
forward in C1's form:

1. two-photo sequence (different sims back-to-back), including a
   live-config-mismatch photo (live selector ≠ photo sim), so a stale `pb`
   cannot masquerade as success;
2. each verification photo's MakerNote family (`[pb+6]`/`[pb+0x5E]`) confirmed
   in-scope before the go; the in-scope set stated (canonical `0x8000` families
   at minimum; AR/advanced photos named separately);
3. pre-declared readings for C1's distinct outcomes: own sim shown = fix works
   (in that case); still Provia = patch inert/fell back or wrong path — report,
   INCONCLUSIVE for mechanism; **wrong sim shown = stale-passing, report, not
   SUCCESS**; **band-only/no-icon on an advanced photo = the stated
   converter-faithful divergence, expected per scope, not a failure** — and the
   scope limit it implies (which photos the patch claims to fix, and which it
   knows it does not).

Without (1)–(3) the build decision is incomplete: the package would license a
mod image whose success criterion cannot be graded.

### E3 (blocking) — The shared-screen behavior is stated plainly but judged, not framed as the owner's choice

**Evidence.** The plain statement is present and correct: every screen-`0x2050`
FSIM preview draw passing the PB gate reroutes — lever review **plus** post-capture
previews (via `0x2051→0x2050`, `F0000046/47` → post `F4000035`) and
`F4000035`-class transitions, plus the seventh reacher (`BL 0x4020F70C` @
`0x4041CDCC`, T-456 §4) (T-455 §2 table). What is not honest is the assessment
layer: *"**Post-capture preview — benign, arguably desirable.** … exactly the
fix's intent, and more correct than stock"* and *"**Transitions (`F4000035`
etc.) — benign.** … Cosmetic only if stale-relative-to-the-previewed-photo"*
(T-455 §2). That is the engineer's judgment of *desirability*, presented with
the same weight as the byte facts. T-454 expressly left the scope question open:
*"If the desired behavior is 'show the photo's film sim on the `0x2050` screen',
those extra entry points are behaviorally consistent; if the patch is meant to
be lever-only, this is an unresolved scope risk"* (T-454 §7, Interpretation).
The patch exceeds the bug report ("when the lever reviews the previous image")
for every post-capture and transition draw — a behavior change the owner has not
accepted, and the package asks him to accept it nowhere: the design verdict
("DESIGNED-VIABLE") and the family of "benign/desirable" language will be read in
sitting 2 as settled precedent.

There is a second conflation inside the assessment. "Benign" covers two distinct
sub-cases the record keeps apart elsewhere: (i) *intended* reroute — `pb` fresh
(just-parsed photo) and the draw shows its true sim; (ii) *stale* reroute — `pb`
holds an earlier photo and the draw shows the wrong photo's sim (T-379
§6(b2)'s stale-passing, which T-448 proves is the *default* persistent state,
not an edge case). The design's failure row (b) lumps both as "a photo's stale
sim shown… cosmetic" (T-455 §6), so a future plan cannot grade a post-capture
draw: is a correct fresh draw success, and a stale draw a failure, or is any
reroute "benign"?

**Suggested change (required).** Reframe §2's assessment as a decision stated,
not a judgment settled: list the rerouted families as a *behavior change beyond
the bug report*, state that the sitting-2 Tier-3 go must explicitly accept or
reject it (lever-only vs whole-`0x2050` scope), and carry the fresh/stale split
into the pre-declared readings (E2 (3)): intended-fresh reroute vs stale reroute
vs stock fallback. Keep the exclusion table as written (non-`0x2050`, mode-`0xa`,
`FUN_40421250` reentrancy caveat, live-view `0x2010` byte-pinned / name
PROVISIONAL) — it is the strongest part of this section and needs no change. The
word "desirable" should appear only as "the engineer judges this acceptable;
the owner decides at the go."

### E4 (blocking) — The stated build-gate chain is incomplete and, in one step, out of order

**Evidence.** Three chain statements exist and they disagree:

- T-455 §7: *"then the plan-critic, then the owner observation — the build gates
  after all three, with the flash-readiness review and the Tier-3 go on the exact
  patch hash"* (ll. 243–246).
- T-456 §8: *"then the build chain (patch build → mod image → owner signing →
  flash-readiness review → merged sitting-2 plan → Tier-3 go)"* (l. 316) — the
  RAM-test session has fallen out of the chain entirely.
- The lead's brief for this review: *"patch payload build (the RAM-test form) →
  the RAM-test session … → the mod image build → the signing → the flash-readiness
  → the sitting-2 plan → the Tier-3 go"* — the only complete skeleton, and it
  still omits the intermediate gates.

What is missing, each of which changes whether a step may proceed:

1. **The RAM test is a new payload class and therefore Tier 3** (AGENTS.md
   "Autonomy tiers" table: first live use of any new payload class; anything
   armed during normal use). It needs its own Tier-0 design → validation →
   plan-critic → Tier-3 go on exact payload/driver hashes, with the standing
   statutes (`.brn` guard + day-of attestation + owner at the camera + 3600 s
   kill + new log + fail-closed after), exactly as the holding chain requires for
   the swap vehicle. The chain as stated jumps from "patch payload build" (Tier-1
   artifact) to "RAM-test session" with no validation/critic/go between them —
   i.e. it implies building the payload licenses running it. It does not.
2. **The RAM-test trigger state is undesigned.** The C1 draw fires on
   `DrawPreviewInfoEx` mode 4/1 via the `ViewRealTimeThread` event path, and the
   screen gate compares the live screen ID. A RAM-test session must state how it
   arms the patched bytes (H12 hook vehicle — which, per Finding F119, writes to
   code addresses only via the proven swap remap, never by direct code writes)
   and how the owner's lever press then fires the draw while USB is disconnected
   for the press and reconnected for capture — the T-451 one-press-two-answers
   shape. That is session-plan content, not design content; but the chain must
   name it as a required design product, or the session will be improvised.
3. **The mod image build's license is unstated.** AGENTS.md requires the builder
   to *first* reproduce the stock `FPUPDATE.DAT` byte-for-byte and record that
   proof before emitting any modified image (satisfied for the container by
   Finding F117, but the C1 builder must still record its round-trip before its
   own emit), to recompute the backdoor verifier's sum and the first-stage load
   sum over the built image, to never touch the first-stage bytes or the NAND
   reserved-block header, and to fail closed unless the stock cave bytes are all
   zero. None of this appears in any chain statement. Flash-readiness must run
   on the **exact signed image hash** (signing changes the container), not on
   "the exact patch hash" (§7's phrase conflates the two) — the patch hash pins
   the payload, the image hash pins the flash.
4. **The built image must re-prove the validated words.** The validator's
   sentinel/mutant discipline ran on the *design*'s 53-word list (T-456 V4, with
   the recorded minute defect that the interpreter's BL-return constant still
   read `CAVE_VA + 44*4` post-fold). The builder's acceptance test must diff
   every changed byte against the declared 216 B (site + 53 words — any other
   diff is a build defect, T-379 §6(e)'s discipline) and re-run the `lr`-sentinel
   + address/base mutants on the *built* image, or the structural `lr`
   discipline (checklist item 9) is attested from prose for the artifact that
   actually flashes.

**Suggested change (required).** Write the canonical chain once, in the design's
verdict section (and in the lead's handoff), in this order, with the tier of
each step stated: (i) patch-payload build — Tier 1, lead + validator sign-off,
stock cave zero-check fail-closed; (ii) RAM-test session plan + its validation +
critic + Tier-3 go on exact payload/driver hashes (new payload class; the
trigger-state design of (2)); live success closes R2 by construction (fires =
was 5) and R1 by observation (E1); (iii) mod image build — Tier 1, F117
round-trip recorded first, verifier sums recomputed, built-image diff +
sentinel/mutant re-run; (iv) owner signing; (v) independent-validator
flash-readiness on the exact signed image hash, with the T-402 framing (E5)
headline-first; (vi) merged sitting-2 plan + Tier-3 go on the exact image hash,
carrying E2's protocol and E3's owner-choice framing. "Any camera-side change
voids the go" (go-pinning rule) applies at (ii) and (vi). A chain that omits
(ii)'s gates or (iii)'s proof must be treated as licensing a step it does not.

### E5 (should-fix, same pass) — Two scope glosses invite overclaim

**Evidence.** (a) §6(c) states *"UI draw fault/hang on `0x2050` preview draws
only (**boot/menu unaffected** — the site is UI-thread preview code long after
boot…)"*. Boot separation is CONFIRMED-scoped; **update-menu separation is not**
— it is PROVISIONAL, carried verbatim from T-379 §4.3 ("the FPUPDATE functions'
indexed callees include neither the dispatcher nor `PB_Draw`"; the menu/view
chain itself not fully traced), and T-456 V5 correctly notes the design carries
it *"not upgraded"* (§5). The §6(c) parenthetical upgrades it in practice
("UI-thread preview code long after boot" says nothing about whether the update
menu ever enters it). Note also the caveat is inherited from a different call
graph: T-379 traced the L2 dispatcher; C1's reachable set is `DrawPreviewInfoEx`
mode 4/1 + `0x4020F70C`'s callers (`{0x4041CDCC, 0x404BE70C, 0x404BE85C,
0x404BE9E0}`) — a fresh non-caller check for the update-menu functions against
*this* set has not been done, and §5's "update-menu separation (see §6)" points
at the section that overclaims it. (b) §7's grade *"PB mode at review **CLOSED BY
CONSTRUCTION (gated; T-456)**"* will be cited downstream as "the mode is 5 at
review" — it is not: it is *"gated-fail is stock"* (T-456 §3.3) with the value
observed only at the RAM test (fires = was 5; falls back = was not). The design
itself glosses it correctly in §4; the grade line does not.

**Suggested change.** (a) Rescope §6(c) (and the §5 reference) to *"boot
CONFIRMED-scoped; update-menu separation PROVISIONAL (T-379 §4.3, carried, not
closed for this path — a non-caller check against the `DrawPreviewInfoEx` /
`0x4020F70C` call set is a Tier-0 filler before the sitting-2 plan, not a design
gate)"*. Do not make the filler a gate; do not quote "menu unaffected" again.
(b) Change the grade line to *"PB-mode risk CLOSED BY CONSTRUCTION (gated);
value observed at the RAM test, not known offline."* One clause each; no
re-validation.

---

## What the package gets right (not repeated as findings)

The dead-class closures are each earned at the grade they claim. The drawer-side
closure stands adversarially (T-448 NOT VIABLE, 88/88; T-449 V1–V5: no clearing
writer in any searched mechanism, seven gates re-verified, contamination
reproduced — capped by the honest point that G3/G4 remain independent even if a
blind-spot writer were found). The pure re-site negative is CONFIRMED-*scoped*
to direct `BL`/`B` (WHOLE-slice census, indirect/computed blind spots named)
and is claimed at that scope. C2's death is quantitative (raw `I` into the
selector domain misdraws `8..11` and OOB-reads `≥11`; no total translation
(T-454 §6)) — "a different patch with a translation table" is correctly called
a redesign, not a resurrection. The L2 closure is worded as *contra-indicated
on this round's evidence* with the early-exit caveat and S-1 PROVISIONALism
carried (baseline==post, markers pre-existing) — a route decision, not a claim
of universal impossibility. The viable chain is complete as an offline chain:
the ordering map proves same PNG family/order, same buffer, same rect, same
dest/layer pair, same fallback (T-454 §5) with the extra-layers caveat bounded;
the design's 216 B accounting corrects T-453's 196 B from the encodings (LDRH
register-form) and the fold's four words are verified word-for-word in the
delta-close; emulation is 76/76 with address/base mutants that bite and a
sentinel that catches both `lr` mutants; the validator attacked both residuals
with its own censuses (79-ref compositor census for R1; snapshot-provenance +
writer census for R2) rather than accepting the engineer's prose. Failure-table
rows (a)–(f) are present and correctly bounded, including *"power cycle does
not fix a flashed patch"* stated twice, H13 scoped to the load-failure class
only, and the T-402 boot-loop framing carried. No live work is licensed; the
camera stays off and stock.

## Checklist

1. **Premises against the record — FINDING (E2).** Every other premise matches
   the record and is correctly graded: the bug mechanism (T-340/Finding F120),
   the owner observation (Classic Neg → PROVIA, T-451), the L2 contra-indication
   (scoped), the drawer closure (T-449), the byte accounting (216 B in the
   396 B pad), the grades (nothing CONFIRMED is merely PROVISIONAL; the
   lever-message identity and the `0x2010` name stay PROVISIONAL). The one
   exception is load-bearing: "pb holds the reviewed photo at the draw" is
   asserted as the fix's behavior (T-455 §2/§6) with no order proof for the
   SNAP2 path.
2. **The state the experiment runs in — PASS for the design; FINDING for the
   chain (E4).** The site's trigger exists in its run state: mode 4/1 draws
   reach `0x4020F70C` on both `[+0xE9]` branches via the common FSIM tail
   `0x4020F76C` (T-453 §3.3 — the reason for siting at the tail), and the
   `0x2050` screen structurally excludes `0x2010`/`0x2100`/`0x2060`/`0x2061`
   contexts by construction (the gate compares the ID itself). What does not
   yet exist is the RAM-test's armed-press state (E4 (2)); that is a session-plan
   product, named there.
3. **Conclusions vs evidence — FINDING (E2, E3).** The viable verdict follows
   from the ordering map for canonical indices; it does not follow for the
   freshness scope (most-recent vs library review), the shared-screen scope
   (whole-`0x2050` vs lever-only), or the advanced outcomes (band-only is not
   "the fix works"). Each alternative explanation — stale `pb`, live-config
   coincidence, convergence with a stale draw — is physically available and
   unseparated by the design's single-photo closer.
4. **Controls and observation windows — PASS.** The controls are the right
   ones (address/base mutants on marker/family/`cmp #5`, both `lr` mutants,
   frozen stock tail asserted from the decode, fallback rows for every gate
   failure). No false "clean" is claimed: R1's window is explicitly the patched
   live observation; the static stack accounting is labeled static (interrupts
   not enumerated) rather than a live proof. E1 corrects when the R1 window
   opens, not its length.
5. **Misreadable outcomes — FINDING (E1, E2, E3).** A stock free look can
   masquerade as R1 closed (E1); a stale fresh-coincident draw can masquerade
   as success (E2); a post-capture reroute can masquerade as either (E3).
   Each needs its own pre-declared reading, supplied by the suggested edits.
6. **Harness and emulator assumptions — PASS.** No gate passes only because it
   was given the values the code expects: the behavioural model is driven by
   converter tables re-derived from bytes (bitfield → index, including the
   `0x800/0x0800` → 5 mapping), not by synthesized satisfying memory (the
   X114/Failure-X114 class is absent); the validator audited rather than merely
   re-ran the suite; the interpreter's stale BL-return constant is disclosed with
   the property re-verified independently. The emulator does not model the
   compositor — which is why R1 is carried UNKNOWN rather than guessed.
7. **Hidden callers and runtime dispatch — PASS (scoped).** No "cold"/"0
   callers"/unreachability claim rests only on the function index: the no-converter
   claim is a whole-slice direct-branch census with its blind spot named; the
   reacher census is branch-target-checked (and the validator's own census finds
   the seventh reacher the engineer missed — the correction is folded). The
   residual "indirect callback outside the mapped path" is carried UNKNOWN in
   T-453 §7, not claimed absent.
8. **Tier and rules — FINDING (E4).** Building is correctly framed as Tier 1
   (never deployed; substance respected with E4 (3)'s unstated proof). The
   RAM-test session and the sitting-2 flash are correctly intuited as Tier 3,
   but the chain as stated places neither of them behind its own
   design → validation → critic → go cycle, and (§7) puts flash-readiness on
   the wrong hash. Standing camera rules (`.brn` ban, no vendor ops, window
   exclusion, first-stage/header preservation, no opening the camera, CodeSentry
   fence via the proven vehicle) are otherwise respected on the page.
9. **Failure modes and recovery — PASS with E5.** Every failure is named with
   its recovery (stock revert from the update menu; H13 only for the
   load-failure class; power cycle explicitly *not* a recovery for a flashed
   patch), nothing stays armed during normal use (the site is review-path UI
   draw code), and the cave's blast radius is honestly limited to `0x2050`
   preview draws. The only defect is the E5 wording overclaim; no failure is
   recoverable by none of the four routes beyond the carried T-402 headline.
10. **Cost — PASS.** No cheaper route to the same answer exists on the held
    record: the offline enumeration (compositor census, `0x886` provenance,
    MMIO/writer classes) is exhausted and honestly carried as UNKNOWN; a
    translation-table variant of C2 is a new design, not a cheaper closure of
    this one. The combined RAM-test + observation sitting is the cheapest live
    closer (one sitting closes R1 + R2 + the E2 freshness test, if E2 is
    applied).

## What could not be checked (and why)

- **The emulation suites and validator script** were not re-run or re-decoded by
  the critic; this review relies on the validated reports and the delta-close
  (the right level for a design-signoff), plus prose verification of hashes,
  counts, and quotes. The live behavior (R1 ghosting, the `0x886` value, `pb`
  freshness, stack under load) is by definition untested until the RAM-test
  sitting runs — the package states this honestly.
- **The canonical Research state body beyond the header** was oriented, not
  deep-read; the lever-fix arc was taken from XHF-652's comments and the four
  task threads. If the body and the header differ on the sitting-2 content
  fork, the header (same-day) governs.
- **The RAM-test payload, session card, and mod image do not exist yet**, so
  their exact hashes, the trigger-state design, and the signed-image
  flash-readiness cannot be checked; E4 states the conditions under which they
  will be checkable.

## Single best improvement (even if the edits are applied)

**E2's two-photo stale test, because it is the one experiment that can falsify
the fix while every current check passes.** A single canonical photo showing
its own sim is consistent with both "the fix works" and "the slot held a stale
parse that happens to name the same sim" — and the latter is the persistent
default state T-449 proved. The two-photo back-to-back sequence with a
live-config-mismatch photo is the only sitting-2 observation that separates
them, and it is also the cheapest: it rides the same combined RAM-test sitting
E1 already requires, at the price of one additional press. Without it, a
successful-looking sitting proves almost nothing; with it, the same sitting
proves the freshness premise the whole 216 B rests on.

---

*Plan-critic, fresh context, read-only outside this file; no Linear writes; no
live work. The lead answers each point in writing per the plan-critic gate
(accepted and fixed, or rejected with the reason); unresolved points go to the
owner with the package. Do not rewrite the package — the lead applies the edits
and returns it.*

---

## Conversion check — E1–E5 @ `d9b91c0` (the lead's pass)

**Verdict: SIGNED OFF — the design package proceeds to the build gates.** The
lead's pass is prose-only (`research/patches/T-455-c1-design.md` only,
1 file, 112+/32−; no script, payload, gate, or mechanics line moves — §1's
216 B form is untouched, the 76/76 emulation header intact). Every edit was
checked against the post-edit text, not the commit message. The six-step chain
in §7 is now the single chain of record; no live work is licensed (steps (2)
and (6) each carry their own Tier-3 go). Unresolved non-blocking residuals
travel with the package below; they change no gate, reading, or tier.

| Edit | Status | Evidence in the post-edit text |
|---|---|---|
| **E1** — R1 sequencing | **CONVERTED** | "Before any build" struck everywhere (grep: zero hits). Header (ll. 8–12), §3 closer (ll. 170–177), and §7 verdict (ll. 278–281) each state in the critique's wording: *a stock-camera free observation cannot observe ghosting and closes nothing; it is not a substitute for the RAM-test observation; R1 closes only on the patched draw at the combined RAM-test + observation sitting (payload build → validation → critic → Tier-3 go → observation), before the mod image build.* The "free observation closes R1" reading is closed in all three places. |
| **E2** — Two-photo freshness protocol (T-379 §9 in C1 form) | **CONVERTED** | New §2.4 (ll. 126–148): the freshness premise stated as assumed-not-proven with the SNMP gap named (L2 has the order proof; SNAP2 maps the draw chain but *no parse-before-draw order, the T-375 negative stands*; single-photo INCONCLUSIVE by construction). Mandates two photos back-to-back with different in-scope sims — MakerNote families `[pb+6]`/`[pb+0x5E]` confirmed in-scope pre-go, canonical `0x8000` minimum, AR/advanced named separately, **including a live-config-mismatch photo** — then the lever review of the *second* photo, with all four pre-declared readings: second's own = fresh (fix works); **first's = stale (the fix is FALSIFIED)**; still Provia = report, INCONCLUSIVE; band-only/no-icon on advanced = expected converter-faithful divergence. Closing line as required: *"This is the only observation that can falsify the fix while every current offline check passes."* §7 grades carry it (`PROVISIONAL until R1 closes and the two-photo RAM test (§2.4) runs`). |
| **E3** — Shared-screen reframed as the owner's choice | **CONVERTED** | "Benign, arguably desirable" struck (the word *benign* survives only in the negated quote *"any reroute is benign" must not be the standing reading*; *desirable*: zero hits). §2 assessment now reads *"a behaviour change beyond the bug report — stated, not judged; the owner's accept/reject at the sitting-2 Tier-3 go is the decision… The engineer judges the whole-`0x2050` scope acceptable; **the owner decides** lever-only vs whole-`0x2050` at the go,"* with the intended-fresh (just-parsed `pb`, T-379 `FUN_404470BC`) vs stale (`T-449` persistent default; T-379 §6(b2)) split and an explicit grading rule for post-capture draws. Exclusions/code (live-view `0x2010` byte-pinned/name PROVISIONAL) unchanged, as required. |
| **E4** — Canonical six-step chain with tiers | **CONVERTED** | §7 (ll. 293–322): (1) Tier-1 payload build, cave zero-check fail-closed, payload hash pinned; (2) **Tier-3** RAM-test session as its own Tier-0 design (two-photo trigger-state design named) → independent validation → plan-critic → Tier-3 go on *exact payload/driver hashes* with every standing statute listed (`.brn` guard, day-of attestation, owner at camera, 3600 s kill, new log, fail-closed); (3) Tier-1 mod image build — F117 round-trip proof **first**, both verifier sums recomputed, first-stage/header never touched, built-image diff byte-for-byte vs declared 216 B + `lr`-sentinel/mutant re-run on the built image; (4) owner signing; (5) independent-validator flash-readiness on the **exact signed image hash** (patch hash pins the payload, image hash pins the flash), T-402 headline-first; (6) merged sitting-2 plan + Tier-3 go on the exact image hash carrying §2.4 + E3 framing. Go-pinning stated at (2) and (6). The validation's RAM-test-less chain and §7's "exact patch hash" phrasing no longer exist anywhere in the design. |
| **E5** — Scope glosses | **CONVERTED** | §6(c) now reads *"boot: CONFIRMED-scoped…; update-menu separation: PROVISIONAL, T-379 §4.3 carried — a non-caller check against the `DrawPreviewInfoEx`/`0x4020F70C` call set is a Tier-0 filler before the sitting-2 plan, not a design gate,"* with the revert "conditionally." R2 grade now *"risk-CLOSED BY CONSTRUCTION… the gate decides the mode byte in hardware at the RAM test; the **value remains offline-unknown**"* (§7 ll. 288–290; §4 heading RISK-CLOSED). The filler is correctly left as a filler, not a gate. |

**Residuals (non-blocking; travel into the RAM-test session card and sitting-2
plan, not back into this package):** (1) §2.4's advanced bullet parenthetical
("(PB index out of range, **or the mode gate fell back**)" reads the mode-fallback
as a band-only cause — a mode fallback yields the stock-tail draw, not
band-only; the outcome class (expected, not failure) is right for both, the
mechanism label is one word loose. Fix opportunistically at the session-card
pass; it cannot misgrade the reading. (2) §7 step (4)'s parenthetical ("the
inverse the lead records") is garbled. No re-validation, no re-critique.

The restrictions this sign-off lifts are exactly the build gates: the design is
byte-complete, validated in its final 216 B form, and its residuals are stated
with live closers that the RAM-test sitting will actually run. The HOLD on the
direction stands lifted; the HOLD on live work stands — every live step below
§7 (2) and (6) still needs its own Tier-3 go.
