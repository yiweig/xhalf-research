# Plan-critic sign-off — T-430 swap design Rev 2 (the last gate before the owner's Tier-3 review)

**Role:** `plan-critic`. **Date:** 2026-12-15. **Mode:** Tier 0, offline, read-only
except this report. No camera, USB, flash, build, or Linear write.

**Artifact under review:** `research/patches/T-430-swap-design-rev2.md` @ `9c4b28f`
(1054 lines; S5 precision fix applied at `9c4b28f` on top of Rev 2 @ `4192429`).
**Validation under review:** `research/validation/T-430.md` @ `024c94b`
(129/129, D1–D11 CONFIRMED, READY), re-run by this critic (129/129 PASS).
**Foundations:** T-428 @ `683b920` / validation @ `51c1805` (kill-criterion census,
NONE FOUND bounded); T-429 @ `6657d27` / validation @ `d6cc85b` (two-copy
structure, refill, benign fail). **Owner's order:** XHF-652 comment `72229d30`
(2026-12-15, four parts), read on Linear (read-only).

**Verdict: EDITS REQUIRED** (narrow, Tier-0 revision; no foundation rework).

The design direction is sound and the foundation is honestly carried — but the
session as written cannot reach its own O-SEEN outcome, and its outcome table
can misread the result it would get. One named leg is missing (the candidate
file at verify time), and until that leg is specified and the outcome table is
made candidate-aware, this design must not go to the owner as the Tier-3
proposal. Everything else in the owner's four-part order is met. The fix is a
document revision plus a validator re-check of the amended §4/§8 — not a
re-derivation of T-428/T-429 and not a HOLD on the direction.

---

## Findings (numbered, by severity)

### Blocking

**F1 — The candidate file at verify time is never staged: §4.1 primes with the
stock file, §4.6 verifies "from `D:\FPUPDATE.DAT`", and no leg changes it.**
§4.1 (lines 388–402) puts the genuine stock `FPUPDATE.DAT` (`3c1c6629…5d68`)
on the card, primes with it, expects the equal-version OlderVer refusal, and
forbids removing it mid-sitting ("removed only after the final power-off").
§4.6/§4.7 then have the owner start the menu update "from `D:\FPUPDATE.DAT`"
with no substitution leg anywhere in the document (grep: no candidate-staging,
hot-swap, or owner-image-on-card step). But the verify that is supposed to
prove the swap is the *owner-signed* candidate (2.00.07, §6) checked against
the *owner's* key. With the stock file still on the card:

- a **successful** swap makes the menu verify **fail** (stock `V` vs owner
  key) — the design's O-REF row, misattributed to "eviction / torn / stale";
- a **failed** swap (stock key still trusted) makes it **pass** — the
  design's O-SEEN row ("confirm screen reached", line 844), i.e. the outcome
  is inverted, and the subsequent version gate (equal 2.00.06/2.00.06) would
  refuse OlderVer — an outcome that has **no row at all** in §8.

*Suggested change:* add an explicit candidate-staging leg to §4 (between
swap and verify, or a redesigned priming) and state its mechanics and risk:
either (a) a pinned hot-swap of the card to the owner-signed image (hash
pinned in the Tier-3 go; camera stays powered; what happens to the primed
R40/R60, the staged `H:\FW_TEMP.DAT`, and the dialog state on a card pull;
re-state the §4.7 gap to include it), or (b) priming with the owner-signed
candidate itself (expected priming outcome becomes the verify-fail dialog,
which §4.1 currently lists as a NO-SESSION abort — that list must change,
and the T-427-proven OlderVer priming is then *not* reused). Whichever is
chosen, §4.7's "no card change / no cable change" minimisation claim and
§4.1's "do not remove mid-sitting" rule must be revised to match. This is
the one edit that stands between this design and the owner's Tier-3 review.

### Should-fix

**F2 — The outcome table (§8) is not candidate-aware, so O-SEEN/O-REF can be
misread even after F1 is fixed.** O-SEEN is defined as "menu verify passes
(confirm screen reached)" and O-REF as "verify refusal", but verify-pass,
version-gate pass, and confirm-screen are three distinct events (verify
before version, §6.4). Add rows/conditions for: OlderVer refusal at the
verify step, BrokenFW (verify-fail, version-correct candidate), and
confirm/install reached — each naming the candidate hash that was on the
card. O-SEEN must require *candidate = pinned owner-signed hash* as part of
its pattern, not just "verify passes". The torn-key handling itself is fine
(see Q2 below); this is about the candidate, not the key.

**F3 — PAGE vs HEAP classification is not operational.** §4.2 requires
"exactly one PAGE pair + one FRAGMENT pair" and excludes HEAP, but the only
in-session discriminators stated are the low-12 invariants + PEM-head +
stock hash (§4.4) — all of which a stale heap copy of the *same stock PEM*
also satisfies (identical bytes; a 1 MiB malloc buffer holding the file at
offset 0 also has low-12 `0x000`). The R-final context reads (§4.2: ±256 B
context, preceding 64 B headers) are presumably the discriminator, but no
decision rule ties them to the PAGE/FRAGMENT/HEAP label, and the "≤4 total
hits" rule does not say whether HEAP hits count. Today this fails closed
(extra hits → abort; a heap-only session → abort), so it is not a safety
hole — but it can waste a sitting or, in the worst case, let a heap copy be
read as R40 (the swap then writes a dead buffer and the verify refuses
benignly). *Suggested change:* state the exact classification rule (which
context bytes decide PAGE vs FRAGMENT vs HEAP) and whether HEAP counts
toward the ≤4 total.

**F4 — §4.4 re-verification appears twice without being named as such.**
The ordering note (lines 372–374) runs "in-session re-verification reads"
*before* the GO/NO-GO leg; §4.5 then runs §4.4 again inside each swap
payload. The duplication is safe (the in-payload check is authoritative and
closes the TOCTOU window), but the document never says which check governs
if they disagree, and §4.4 item 5's "owner-key length gate (451/294)" is
described as an in-payload refusal while a payload holding only the 451 B
PEM cannot know the DER length. *Suggested change:* name the pre-GO leg
advisory and the in-payload check authoritative; split the length gate
(host-side: PEM 451 + DER 294 before build; in-payload: PEM length +
stock hash).

**F5 — Copy order is left to the builder ("either order the builder pins",
§4.5) while S3's parenthetical depends on which copy is A.** S3 (line 292)
says the next verify would read the page-cache owner copy "only if A were
R40". Pin the order in the design (R40 then R60, as §4.5 lists first), so
the S3 row is either always-true or always-false, not builder-dependent.

### Notes

**F6 — R1's bound wording slightly overstates the prefix gate.** §9 R1 says
both roots "are SD-card, never NAND". If the WiFi-registered `%s` after the
`H:/D:` prefix contained traversal (`../`), the mapped path could in
principle leave `/media/diskh/` — but the traversed target is still a
*candidate file* the verifier parses as a container (a PEM or rootfs file
fails the header parse → benign refuse), never the installed firmware,
which is not a Linux file. The bound holds in substance; tighten the
sentence to "candidate-only, never the installed firmware" rather than
"SD-card roots only". See Q4 on whether the offline writer check should be
required.

**F7 — §4.7's "seconds to tens of seconds" is an estimate, not a bound.**
A page-cache reclaim can occur in well under a second under memory pressure;
the 3-load fragment bound is the hard bound, the human interval is not.
The design already grades a missed window as benign refuse (never flash),
so this affects only success likelihood, which the validator correctly
leaves unrated (blind spot 4). One sentence stating that explicitly would
close it.

**F8 — §6's "functional edit for the intended mod" is a placeholder.** The
owner package must not imply the swap design decides *what* gets installed.
State plainly: the swap session's install, if reached, is the T-402
pipeline's image (version-scheme proof and/or the named mod from its own
task) — no mod content is decided by T-430. Otherwise the owner may read
"swap approved" as "a mod is approved".

**F9 — The O1 class-byte layout must fit the layout-B budget.** §10.1 pins
~0x160 B output/round; 72 hit-words alone are 288 B. With the expected ≤4
hits this fits, but the builder's layout must state the cap-overflow
behaviour (fail closed, never truncate silently) as a Tier-1 acceptance
test — the validator's disclosed blind spot, carried here so the owner's
package holds it.

**F10 — Terminology.** §3.4 step 3's "APP builder" (firmware boot builder)
vs the image builder (§6) — same word, two referents. One word change.

---

## Answers to the review questions

**Q1 — The owner's orders, met?** Yes on all four, with F1 as the one gap
inside order 3's session (the orders themselves did not name the candidate
leg; the design still owes it).

1. *Kill-criterion gate first:* met. T-428 NONE FOUND (bounded) is
   integrated honestly in §1.1, and the bounds travel with every reliance:
   the candidate-only + prefix-gate bound (§1.1 row 2, §9 R1), boot-unkeyed
   (§1.1 row 3, load-bearing for the power-off undo), RAM-dispatch
   INCONCLUSIVE marked immaterial with reasons (§9 R2). Nothing cited as
   CONFIRMED is merely PROVISIONAL here.
2. *Two-chunk structure carried exactly:* met. Both copies, low-12
   invariants `0x000`/`0x33E`, refill R40→R60→NAND, missed-copy benign fail
   with no flash write (§1.2, §8). The validator's V7 conditions are
   discharged as named requirements (§2).
3. *Three binding requirements as named legs + write path as its own risk
   class:* met. O1/O2/O3 are §4.2/§4.3/§4.4 with the §2 discharge table;
   §3 is the write-path risk class (exact descriptor, sequential
   discipline, S0–S6, power-off proof). Subject to F1–F5 edits.
4. *Recovery story up front and confirmed:* met. §0.1 states it before the
   session is designed; §7 re-checks every link against F104/F105/CurrVer
   and the validator (D4) found no part failing. The pre-/post-install
   distinction (power cycle alone vs power cycle + stock file) is correct.

**Q2 — Can the design misread its own outcome?** The torn-key false-pass is
handled without overclaiming: §4.6 derives the benign direction from the
confirmed fail path (loader return 5 → nonzero STA result → normalize-to-1
→ UI fail branch, no flash), carries the `+0x80` writer as UNKNOWN, bounds
it with the complete-PEM + memcmp re-read, and grades "torn = benign" as
*high confidence, not certainty* — exactly the grading T-429 §5 requires,
and the validator (D7) confirmed it. But O-SEEN/O-REF as written *can* be
misread for the candidate reason (F1/F2): with the stock file on the card,
pass means the swap failed and fail means it worked. Every other branch
(O-NR, O-AMB, O-FAULT, O-NOGO, O-AB) grades correctly and names its
recovery.

**Q3 — Risk-class soundness:** sound. The one-bit remap is field-exact
(validator D1: field diff is exactly `["AP2"]`, XOR = `1<<15`, AFE=1 gloss
PL1 RO→RW / PL0 no-access, WORD mutants bite — I re-verified the arithmetic:
`0x1D406 ^ 0x15406 == 0x8000`, `86846>>12=21`, `&0xFFF=0x33E`,
`62+451=513` → 9 lines). Sequential never-overlapping + straddle-abort is
stated as a gate, not an aspiration. The S0–S6 table is complete at
recovery granularity (validator D3; mid-`TLBIMVA`/mid-clean deaths are
subsumed by S1/S2 with identical recovery — I agree they are not missing
states). The power-off undo proof is complete (§3.4, six links; the F104
UNKNOWN-record bound is disclosed and immaterial as stated). Nothing
load-bearing is left implicit except the F3 classification rule and F5
order pin.

**Q4 — Residuals:** bounding R1 (rather than closing it) is acceptable for
the owner's decision *at design sign-off*: the prefix-gate bound caps the
worst case at a candidate refusal, never a boot loop, and T-428's own
best-next-check is cheap but non-load-bearing. The optional offline
writer-enumeration should **not** be made a design gate; the lead should
schedule it as a Tier-0 filler task before the live proposal (it is the
validator's single best remaining check and costs no camera time), and
record it either way. R2 (RAM dispatch) immateriality and R3 (`+0x80`
writer) bounded-by-complete-PEM are both correctly carried.

**Q5 — Phase-structure honesty:** the design is honest about what is
decided now vs later — PASS (design) / INCONCLUSIVE (live), NO BUILD,
"a builder, a live go, and the §4 gates stand between this validation and
any camera action" (validator D11, §12). Two exceptions keep this from
being fully honest today: F1 (the install leg cannot work as written, so
what the Tier-3 go would authorize is misdescribed) and F8 (no mod content
is decided here, and the package must say so). Fix those and the honesty
holds.

**Q6 — Package readiness:** with F1/F2 fixed (and F3–F5 applied), yes.
The owner would then have on the record: the validated foundation (T-428
NONE FOUND bounded; T-429 both-copies + benign fail), the write path as
its own risk class with the death table and power-off proof, the recovery
story confirmed against F104/F105/CurrVer, the bounded residuals, the
blind spots (no payload bytes; no live SMP read; no swap-boot full PAs;
eviction bounded not predicted), and the exact scope of his approval —
the Tier-1 build chain only, with any live step under its own Tier-3 go
with pinned hashes. As the design stands today, F1 means the package
would ask him to approve a session whose verify step cannot produce the
outcome its table predicts. That is the whole of the EDITS REQUIRED.

---

## Checklist (AGENTS.md plan-critic checklist)

1. **Premises against the record — FINDING (F1).** Foundation facts are
   still true and correctly cited (validator D1–D11; I re-ran 129/129).
   The one false premise is implicit: "the file on the card at verify time
   is the owner-signed candidate" — it is the stock file (§4.1). Nothing
   cited as CONFIRMED is PROVISIONAL; no answered question is re-asked.
2. **State the experiment runs in — PASS.** Targets exist only after
   priming; the design primes, scans, and aborts if residency does not
   reproduce (§4.1/§4.2). The reader (CPU1 Linux) and writer (CPU0) are
   both in the session; coherence is a named gate, not an assumption (§5).
3. **Conclusions vs evidence — FINDING (F2).** O-SEEN claims more than the
   verify can show *for the candidate actually on the card*; with F1/F2
   fixed, each outcome follows from what the round can observe.
4. **Controls and observation windows — PASS.** Negative controls are
   carried (stock-hash gate, full-word L1 gate, length gate, X115 live
   refusal as the wrong-key bound). The swap→verify window is bounded by
   eviction mechanics; a missed window is graded benign, not clean.
5. **Misreadable outcomes — FINDING (F1/F2).** The stock-candidate pass is
   the undeclared alternate cause of O-SEEN. The torn-key, stale-CPU1,
   eviction, and fault branches each have their own pre-declared reading.
6. **Harness and emulator assumptions — PASS.** No payload bytes exist, so
   no gate passed on harness-supplied values. The validator's harness is
   specification-level and says so (blind spot 5); the Tier-1 build will
   need its own emulation/validation of the swap legs.
7. **Hidden callers and runtime dispatch — PASS.** The kill-criterion and
   target-set claims rest on wider censuses than the function index
   (validator-broadened: conditional BL, BLX-imm, movw, pointer tables,
   17-caller copy census); the one formally INCONCLUSIVE residue
   (RAM-resident dispatch) is carried with an immateriality argument.
8. **Tier and rules — PASS.** Design is Tier 0; the embedded live session
   is correctly classed Tier 3 with its own go, pinned hashes, `.brn`
   guard, day-of attestation, fail-closed drivers, nothing armed after.
   No CodeSentry interaction; no protected region or first-stage byte is
   touched by the swap. Go-pinning rule respected (camera-side changes
   void the go).
9. **Failure modes and recovery — PASS.** Every S-state recovers by power
   cycle; no state writes flash; the flash-leg headline (recoverable by
   none of power cycle / battery pull / menu reflash / H13) is stated
   verbatim-first (§6.4) and not relaxed. F9/F10 correctly carried.
10. **Cost — PASS.** No cheaper route to the same answer: the swap
    question is inherently live (per-boot PAs, per-boot SMP). The one
    cheap offline item (R1 writer enumeration) is correctly optional.

## What I could not check

- **The candidate-staging mechanics** (F1 fix): whether a hot card swap is
  safe on this camera, or whether owner-candidate priming populates
  R40/R60 the same way, cannot be settled offline — the revised design must
  state the chosen mechanics and its risk, and the Tier-1/first-live-step
  plan must treat the card handling as its own checked procedure.
- **Live SMP/ACTLR on a swap boot, swap-boot full PAs, eviction timing:**
  undecidable offline by definition (validator blind spots 2–4); the
  design correctly leaves them to the session's own gates.
- **Linear beyond context:** I read XHF-652 (owner's order, `72229d30`),
  XHF-677, XHF-676, XHF-675 for state; I wrote nothing there.
- **Prior harnesses** (T-417 65/65, T-420 regressed gates): cited as
  regression gates, not re-run; they remain gates on the built payload.

---

*Critique only. The lead answers each point in writing; unresolved points
travel to the owner with the package. No plan rewritten, nothing sent to
the camera, no other agent's files touched.*

---

## Re-review — the corrected design @ `8d2b7a2` + T-430b @ `6f02b01`

**Date:** 2026-12-15. **Artifact:** `research/patches/T-430-swap-design-rev2.md`
@ `8d2b7a2` (lead's §9 corrections on the patch-engineer's option-(b)
revision @ `0e003c7`). **Validation:** `research/validation/T-430b.md`
@ `6f02b01` (118/121 with 3 defect reproductions → corrected; harness
re-run **121/121**, re-run by this critic: 121/121 PASS, rc 0; the original
T-430 harness at 125/129 is token-only per T-430b §7, substance rechecked
there). **This critique's original verdict above stands as the record of
the Rev 2 text @ `9c4b28f`; this appended section is the re-sign-off.**

**Verdict: SIGNED OFF.** Every finding of the original critique is
addressed in the corrected text — F1 (blocking) with the mechanism, the
outcome table, and the procedure all sound; F2–F5 each applied; F6–F10
confirmed applied by T-430b §7 and spot-verified here. The T-430b
citation defects (wrong handler, wrong dialog, 451/294 leftovers) are
corrected in the operative text and the harness is green. Three
non-blocking citation-hygiene leftovers remain in explanatory prose (N1–N3
below): they change no gate, recovery, or outcome grading — T-430b itself
graded the post-swap hedge harmless (same benign recovery) — and the lead
should fix them opportunistically at the next Tier-0 touch without a new
validation cycle. **The design may go to the owner for his Tier-3 review.**
What his approval would authorize is the Tier-1 build chain only; the
live session still needs its own Tier-3 go with pinned hashes (including
the candidate's), per Q5 below.

### 1. F1 (blocking) — ADDRESSED, mechanism CONFIRMED

Option (b) is now explicit and is the only candidate path in the session
(§4.1, lines 396–545; §4.6, §4.7):

- **Owner-signed container as `D:\FPUPDATE.DAT` from the start** (§4.1.1
  step 1, lines 415–422): pinned hash = the Tier-3 go's pin, candidate
  version 2.00.07, "No other company file is on the card (the stock file
  is not present — see §8: a stock file on the card would invert the
  outcome)". The inversion is now excluded by construction, not just by
  grading.
- **Copy-before-verify basis** (§4.1.2, lines 467–476): SetupMenu copy
  `0x40498E98` before verify `0x40498EA8 → 0x40583FC0`, T-430b R1(a)
  re-derived with own A32 decoder + capstone (10/10 agree) and mutants
  biting. Dual-handler note present (boot `0x405AE058/0x405AE068` is not
  this session's entry).
- **Key resident before the refused RSA** (§4.1.2, lines 477–502): core
  order header → version → hash → **key loader `0x7538C`** → RSA
  `0x75540`; header/hash pass on the owner container (§6.2-preserved
  fields), so `fopen/fread` through `generic_file_read_iter` populates
  R40 (page-first) and R60 (fragment refill) *before* the RSA failure.
  T-430b R1(a) CONFIRMED; the refused priming loads both copies exactly
  as the OlderVer priming did.
- **Stay-on at the expected `BrokenFW!`** (§4.1.1 step 3, lines 429–449):
  dismiss + back out; powering off voids the priming and is the defined
  abort; basis stated (SetupMenu fail branch returns at `0x404992E8`,
  log/UI-only call set, no engine/reboot/power-off — T-430b R1(b) wide
  census on the SetupMenu path). Step 4 (lines 450–460): `BrokenFW` at
  the SetupMenu screen is the EXPECTED O-PRIME outcome, not an abort;
  the abort list is narrowed to other outcomes (pass/confirm, OlderVer,
  Copy Failed, BtTimeout, install-offer, power-state, hash mismatch).
- **Same-file same-sitting second attempt** (§4.1.2 lines 503–513;
  §4.6 lines 747–763): re-enter the menu, the same pinned file is
  re-copied and re-verified against the swapped key. The
  dismiss-and-back-out micro-procedure is honestly disclosed as
  bench-verified, not code-proven (T-430b R1(c) INCONCLUSIVE on the
  keypress detail; T-420 OlderVer precedent supports it) — carried as a
  Tier-1/first-live-step duty, not hidden.
- **Hot-swap refused on the owner's procedure-change reasoning**
  (§4.1.3, lines 515–545): card-door/power-cut risk per T-420 §4.1, the
  offline-undecidable card-door question stated as the reason to refuse
  rather than bound, plus timing/machinery costs. T-430b R1(d) CONFIRMED.

**Outcome table candidate-aware, inversion closed:** O-PRIME (priming
`BrokenFW!`, expected, stay on), O-SEEN (four-part: pinned hash +
verify-pass as a distinct event + version-pass + confirm — a pass of any
other file is explicitly not O-SEEN), O-OLDERVER (always anomaly),
O-BROKENFW (post-swap, distinct from O-PRIME, power cycle), O-REF
(pinned hash, `BrokenFW!` dialog). T-430b R2 modelled the grading
function over coherent worlds with address/base mutants (dropping the
pinned-hash or version-pass requirement is caught) — no world yields
O-SEEN with the wrong file. The §4.6 three-events split (verify /
version / confirm, lines 754–763) and the literally-cardless §4.7
(lines 790–827, F7 estimate-vs-bound sentence present) are correct.

### 2. F2–F5 (should-fixes) — each ADDRESSED

- **F2:** §8 is candidate-aware in every verify row (O-PRIME/O-SEEN/
  O-REF/O-OLDERVER/O-BROKENFW each name the pinned hash); scan/gate rows
  sit under the session-wide same-file invariant (§4.1). T-430b R2 noted
  the Appendix's "every row names the candidate" as literal
  overstatement for scan rows — wording, not a misread path (no scan row
  is satisfiable by the wrong file), and I agree.
- **F3:** operational decision rule at §4.2 lines 593–627 — low-12
  provisional (0x33E → FRAGMENT; 0x000 → PAGE/HEAP), R-final context
  decides (FRAGMENT = fragment-continuity; PAGE = page surroundings, no
  malloc header, no 1 MiB-zero-run, page-base read holds; HEAP = heap
  surroundings; indeterminate ⇒ OTHER, never defaulted to PAGE); HEAP
  counts toward ≤4 but satisfies nothing. T-430b R5 formalised the
  96-combo truth table (every combo maps to exactly one label) with
  default-to-PAGE mutants caught. One builder observation carried
  (T-430b §6(i)): the zero-run half wants following-page context beyond
  ±256 B — pageBase + malloc-header already discriminate; the builder
  must harvest enough context. Fail-closed throughout.
- **F4:** §4.4 lines 671–714 — advisory (pre-GO, never authorizes) vs
  authoritative (in-payload, governs), disagreement rule stated; host
  gate 451+294 vs in-payload 451 + stock-hash only. The §3.1/§6.1
  leftovers that T-430b flagged (`R6-SPLIT-COMPLETE`) are aligned by
  `8d2b7a2` (verified in the diff: §3.1 step 2 now says "the 294 B DER
  length is a HOST-side check per the §4.4 split"; §6.1 now says the
  payload enforces the 451 B span gate live, 294 B host-side).
- **F5:** §4.5 pins R40 → R60 with reason (direct source first); S3's
  parenthetical is now always-true as written. T-430b's page-residency
  elision note is accepted as compression (session dead, not relied on).

### 3. T-430b citation corrections — verified in the `8d2b7a2` diff

SetupMenu citations throughout the operative text: §4.1.1 step 3
(`0x40498E98` copy, `0x40498EA8` verify, `BrokenFW!` state `0x40498F00`,
return `0x404992E8`, dual-handler note lines 440–446); §4.1.2 staging
chain; §8 O-PRIME/O-REF/O-BROKENFW patterns; §10.1 priming row (line
1125); S6 row (`BrokenFW!` at the SetupMenu state, post-swap
distinction). Priming-vs-post-swap `BrokenFW` distinction stated in the
rows themselves (O-PRIME: stay on; O-BROKENFW: power cycle). The dead
`§12.9` cross-reference now reads "see §12 (the handoff's named
targets)". Harness re-run by this critic: **121/121 PASS**.

### 4. R4 owner-facing discipline — stated plainly enough

§4.1.1 step 3 + O-PRIME: the owner *dismisses the dialog and backs out;
powering off would void the priming; the camera stays on because the
fail branch returns*. Step 4 makes the expected dialog non-abort in so
many words. The one limit (T-430b blind spot 3): the exact on-screen
wording of the SetupMenu `BrokenFW` state is not in held plaintext —
but the owner has seen `BrokenFW` live (X115), so the expected outcome
is recognizable, and the Tier-1/first-live-step plan carries confirming
the exact rendering and the dismiss keypresses. That is enough for the
owner to act on at the camera; it is not a sign-off blocker.

### 5. Residual notes (non-blocking; no revalidation needed)

- **N1 (§0, line 65):** the §0 summary still names the boot dialog
  ("Check FW file FAILED" / "Please turn OFF camera") as the
  missed-window outcome, while the operative rows (§8) correctly name
  the SetupMenu `BrokenFW!`. Same benign recovery; summary wording only.
- **N2 (§4.6, lines 753, 770–775):** the menu-verify leg names
  `FUN_405AE02C` (the boot handler) for the re-copy, and the torn-key
  paragraph traces the boot fail branch's strings. Mechanism identical
  on both handlers (T-430b R1(a)/(b)); §4.1.2 carries the correct
  SetupMenu citation. One-word hygiene at the next Tier-0 touch.
- **N3 (§1.2, line 117):** the foundation table's boot-handler wording
  is correct *as a T-429 V5 fact* and not a menu claim — no change
  needed; listed only so the three occurrences are not conflated.

None of N1–N3 changes a gate, a recovery, or a grading; the lead should
fix N1/N2 opportunistically and record the fix, without a fresh
validation cycle (the validator has already confirmed both handlers are
order-identical and both fail paths return without flash).

### 6. Package readiness (Q5) — READY for the owner's Tier-3 review

Everything he needs is on the record: the validated foundation (T-428
NONE FOUND bounded @ `51c1805`; T-429 both-copies + benign fail @
`d6cc85b`; T-430 D1–D11 @ `024c94b` with the F1-touch regression in
T-430b R7); the write-path risk class (§3, untouched — descriptor,
sequential discipline, S0–S6, power-off undo); the recovery story (§0.1
up front, §7 confirmed, power-cycle-first ordering intact); the
candidate-aware outcome table (§8, inversion closed); the bounded
residuals (§9 R1–R6 — R1's optional offline writer check remains the
lead's Tier-0 filler decision, not a design gate, per the original Q4);
and the blind spots stated as blind spots (§12 target 9, §13, T-430b
§11: no payload bytes yet; no live SMP read; no swap-boot full PAs;
eviction bounded not predicted; dismiss keypresses bench-verified).

What his approval would authorize: **the Tier-1 build chain** (swap
payload with O1 full-PA + pattern-class reporting, class-byte layout
within the layout-B budget with fail-closed cap overflow per F9, and the
owner-signed container built per §6 — T-430 deciding no mod content, F8)
and its fresh validation. What it would **not** authorize: any live
step. The live session needs its own Tier-3 go pinning the payload,
driver, and candidate hashes, plus the day-of attestation with him at
the camera — exactly as the design states.

*Re-review only. The lead owns canonical grades and the Linear record;
unresolved points (N1–N3) travel with the package as fixed-and-recorded
hygiene, not as open design questions.*
