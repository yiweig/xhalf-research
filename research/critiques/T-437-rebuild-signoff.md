# T-437 rebuild sign-off — plan-critic review (the gate before the owner's decision packages)

**Task:** T-437 (Linear context XHF-652, owner's notes @ `93948138`). **Role:** `plan-critic`.
**Date:** 2026-12-16. **Package under review:** `069db04` (build) + `400b844` (validation),
both integrated/pushed by the lead; reviewed at HEAD `400b844` (no later commits).
**Method:** fresh eyes; re-ran every suite for ground truth; independently decoded the
CP15 bytes with a third decoder written for this review; verified all pins from the
files; checked design Appendix F and the plan's pin rows against the files.
Read-only everywhere except this file. No Linear writes; nothing sent; nothing executed
on any camera.

## Verdict: **EDITS REQUIRED** (narrow — package wording and pin currency only; no substance change, no HOLD)

The rebuild is sound and the validation is genuinely decoder-independent. The owner's
two directives are implemented in the bytes, the instrument error is closed at both
layers, and the wedge's honest status is carried. Nothing here needs rework of the
payloads, driver, or restructure. What requires edits is what the **decision packages
must say** (and one line of currency in the plan file): two committed wordings overstate
what the evidence grades support, and the standing session plan still pins the fifth go.
The lead has already committed in Linear (XHF-652, validation handoff @ `400b844`) to
carry "the consequence, not the number" and to state the F1 explicitly — these edits
make that commitment checkable in the packages themselves. If the packages carry the
sentences suggested below, this sign-off converts to **SIGNED OFF** without a second
review of substance; unresolved points would in any case go to the owner WITH the package.

---

## Ground truth re-established by this review (not taken on trust)

- **Suites re-run, all green:** `t437_swap_build.py` reproduces slice
  `0414a294…` / verify `1b6877c5…`; `t437_gates.py` 78 PASS / 0 FAIL;
  `t437_session_driver.py --simulate` 38 pass / 0 fail; `tests/t437_fake.py` leg_swap
  PASS (6/6); `tests/t437-validate.py` 287 PASS / 0 FAIL; `tests/t437-validate-extra.py`
  32 PASS / 0 FAIL; frozen `t433_gates.py` 77 PASS (regression, frozen bytes untouched).
- **Pins verified from the files** (full SHAs, `sha256sum`):
  slice `0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0` (468 B);
  verify `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda` (316 B);
  driver `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152`;
  wrapper `aff14dd531aeaca651059c13dc2613be39222f38e1d25b0bb006b35405f34541`;
  frozen P1 `60abdfb6…` / P2 `66147bc2…` byte-identical to the recorded pins.
  Wrapper candidate/tooling pins (`606f629b…`, `866dbd8d…`, `5cc2c9b5…`) are
  byte-identical to the t433 wrapper's — "candidate/tooling unchanged" is TRUE.
- **Third, independent CP15 census** (this review, raw-field decode over every
  4-aligned word, L as the MCR/MRC discriminator): slice static order exactly
  `[DCCIMVAC(ee071f3e), DSB(ee071f9a), ISB(ee071f95), DCCMVAU(ee073f3b),
  DSB(ee073f9a), TLBIMVA(ee082f37), DSB(ee072f9a), ISB(ee072f95)]` — **two real
  ISB `c7,c5,4`, zero ICIALLUIS**; verify zero MCR; frozen P1 ICIALLUIS
  (`ee072f11`) twice + zero ISB, P2 once + zero ISB. The maintenance contract
  (Appendix F F-1: `DCCMVAU(c7,c11,1) → DSB(c7,c10,4) → TLBIMVA(c8,c7,1) → DSB →
  ISB(c7,c5,4)`, PoC `DCCIMVAC → DSB → ISB`) is satisfied in the bytes, not in the
  comments.

## Findings (ordered by severity; each with a concrete suggested change)

### E1 (high — owner-decision honesty) — "+48 B" is stated as *measured* where the validator grades it INCONCLUSIVE
**Evidence:** build report §2 (lines 96–98: "Measured: memcmp setup + loop + F0-status
plumbing costs +48 B over the slice payload's budget") and Appendix F F-3 ("costs a
measured +48 B"); validation verdict table (line 59) + §6: **INCONCLUSIVE — "the +48 B
measurement itself not reproduced"**; consequence confirmed (468/472 B, 4 B spare;
verify round exists by design). The lead's Linear handoff already promises "the
consequence, not the number," but the two committed documents the packages will cite
still say "measured."
**Suggested change:** in both decision packages, carry the validator's grade verbatim:
*"The per-slice memcmp does not fit — consequence CONFIRMED (468 B used, 4 B spare of
472 B; the load-bearing gates were refused to be dropped); the +48 B measurement is
INCONCLUSIVE (not reproduced by the validator). The owner's own alternative (full
memcmp as its own read-only round) is implemented and verified."* Do not quote the
number without its grade. Optional cheap closure (checklist item 10): building the
per-slice-memcmp variant offline and measuring it would turn the number CONFIRMED for
the cost of one build — worth doing before citing 48 B to the owner as fact, but not
required for the restructure decision, whose consequence is already confirmed.

### E2 (high — owner-decision honesty) — "No round ends remapped" is absolute; the F1 path ends remapped
**Evidence:** Appendix F F-2 ("no round ever ends with the Linux section remapped"),
build §1 (line 60), driver `leg_swap` docstring (lines 1204–1207: "NO round ends with
the section remapped (the acceptance rule)"); validation V2 dynamics (lines 141–146):
an F1 round (restore store corrupted) **does end with the slot remapped** — it reports
`0xF1`, never `1`, the driver aborts, power-cycle recovery applies (RAM descriptor
rebuilt from flash).
**Suggested change:** packages must use the qualified rule: *"No SUCCESSFUL (status-1),
E1 or F0 round ends remapped. The F1 failure path ends remapped by definition — it is
the failure report (`0xF1` stored only after the restore STR was attempted), never a
silent state; the driver aborts on any non-1 verdict and recovery is the power cycle."*
As stated, the F1 path is acceptable: it is loud, fail-closed, and recoverable — but
only under the qualified wording. If the packages repeat the absolute form, the owner
confirms a rule the bytes do not obey.

### E3 (medium — pin currency) — the standing session plan still pins the fifth go
**Evidence:** `research/plans/2026-12-16-dryrun-sitting1.md` pin table (lines 10–15)
and the ask (line 199) still carry driver `13f423f0…`, wrapper `78c5eda5…`, the frozen
payloads `60abdfb6…`/`66147bc2…`, and the FIFTH GO. The package's pins are
`90330acd…` / `aff14dd5…` / `0414a294…` / `1b6877c5…`, driver go string
`OWNER-GO-T437-DRYRUN` (driver line 62, fail-closed `SESSION_APPROVED=False` line 61).
**Suggested change:** the decision packages must either (a) carry a re-pinned plan with
the four new SHAs + the new go string in the pin table and the ask, or (b) explicitly
state the sitting-1 plan is superseded and the sixth sitting will be proposed under a
re-pinned plan. The sixth sitting is its **own Tier-3 decision — NOT licensed by these
packages** (build §6 and validation V7 both say so; the packages must repeat it in the
ask, not only in a limitations section).

### E4 (medium — new-structure risk surface) — the 6-round structure's own risks must be stated for the owner, in this order
The S6a inter-round state is eliminated, but the restructure is not risk-free, and the
build/validation state the F1 and the verify dependence more plainly than the round-count
exposure:
1. **The unexplained wedge class is NOT removed.** The run-5 datum stands: the camera
   wedged on a warm-pop USB timeout with **no code-address write, no payload armed**
   (`23f4db0`). Neither candidate (missing ISB, inter-round live remap) explains that
   datum, and both are removed only "by construction" — the fix removes the candidates;
   **the next live round is the test**. The packages must not let "both candidates
   removed" be read as "wedge explained."
2. **Round count doubled the exposure to that class.** Per copy: 3 rounds (S1, S2,
   VERIFY) instead of 2 phases; swap phase total 6 rounds + 2 pre-arms, each
   `run_round` running warm/gadget/payload pops and rewriting the split PEM into the
   OBJ0-buffer window (PLACE/OUT) every round (driver lines 471–473, 488–490). More
   pops = more chances for the unexplained USB-timeout class to fire, and a longer
   per-copy eviction window (T-429 semantics: the written copy is evictable RAM until
   the verify + REREAD land). Per-round 30 s ceiling and hook-restore-per-round are
   unchanged (driver `CEILING_S=30.0`, `finally` restore); no total-session bound change
   is stated in the package — the packages should state the per-round ceiling and the
   3600 s host kill explicitly against the new round count.
3. **Verify-round dependence (honesty chain).** A slice round's status 1 means only
   "written, cleaned, restored, descriptor-verified" — content proof is the verify
   round's (full memcmp + record check) plus host REREAD/DOUBLEREAD. Verified: no
   bypass exists in `leg_swap` (any non-OK record or non-PASS hook restore aborts,
   driver lines 1224–1231) and REREAD compares against the owner PEM, never stock.
   The packages must name verify + REREAD as load-bearing: a future edit that skips
   them would make slice-1 a lie, and the validator's drop/torn/forged-record mutants
   are what currently prove the chain bites.
4. **F1 acceptability** — see E2: acceptable as stated *only* as the qualified failure
   report with power-cycle recovery.

### E5 (low — instrument citations) — the builder's MRC-like check is vacuous as written; cite the validator's census as authority
**Evidence:** validator V1 (lines 88–96): the builder gates' `raw_is_mrc_like` keys on
`bit4==0` while the true MRC discriminator is L (bit20); every real MRC has `bit4==1`.
On these four payloads both censuses agree (zero MCR, zero bit4==0 cp15 hits) and the
builder's UNKNOWN-tuple + capstone tuple-for-tuple agreement still catch what the
MRC-like branch misses — so the verdict stands, and this review's third census agrees —
but the packages should cite the **validator's L-based census** (and, now, this third
decode) as the authority for "no MRC," not the builder's G0/G1 MRC assertion. Same
for the dormant ADD-carry note in the builder emulator (validator V2): no payload
branch follows ADD flags, so it is dormant; the validator's emulator implements carry
correctly. Neither defect touches a verdict; both are recorded so the packages don't
over-cite the builder layer. If the builder gates are re-run in future, the
`raw_is_mrc_like` predicate should be fixed to key on L — a one-line change the lead
may take as Tier 0.

### E6 (low — recovery qualification) — "power cycle only, H13 never needed" is a model claim
**Evidence:** build §3 table + validation §6 ("that is a model claim, not a hardware
proof"). No modelled fault row resists the power cycle (payloads run only in the armed
hook, RAM-only, no APP/flash byte changes, volatile window bytes, hook restored per
round), and no row invokes H13 — but the MCRs are NOPs with a trace in emulation, the
descriptor-aware write model drops instead of faulting, and MRS/MSR are counts. The
packages must carry: *"every modelled fault row recovers by power cycle; this is a
model claim, not a hardware proof; the first live sitting remains Tier 3."* Keep the
pinned fatal spin (T-414) as the in-round fault class.

## Answers to the review questions

1. **Directives faithfully implemented?** Yes in the bytes, with the two wording
   corrections above. (1) Real ISB everywhere the contract demands: verified by this
   review's census (shared maint quintet + PoC tail, zero ICIALLUIS, verify zero MCR).
   (2) S6a default: per-copy S1 [0,336) → S2 [336,451) → VERIFY, 6 rounds, restore
   writes the constant REQ+8 (slice never loads the record — statically proven,
   validator V2), gated after every invocation; **no silent fallback** — the memcmp
   lives in the verify round per the owner's own alternative. The infeasibility is
   honestly carried **only if** E1's grade travels with it: consequence CONFIRMED,
   "+48 B" INCONCLUSIVE.
2. **Decoder rule structural at both layers?** Yes, demonstrated not asserted: the
   builder's raw-field census + capstone tuple agreement fails both frozen payloads;
   the validator's own L-based decoder + interpreter fails them again; this review's
   third decode fails them a third time — same bytes (hash-pinned), same conclusion.
   The regression guard (ISB→ICIALLUIS census mutant) bites at the validator layer
   (V5). The instrument-error closure is real; cite it with E5's caveat.
3. **Wedge status honest?** Yes. UNKNOWN in build §6, Appendix F closing paragraph,
   validation V7/§7 ("Wedge cause UNKNOWN… neither proven"), and the Linear handoffs.
   The packages must keep "removed by construction, neither proven" and add E4.1:
   the run-5 no-code-write datum is unexplained by either candidate, and the next live
   round — a separate Tier-3 go — is the test.
4. **New structure's risks honestly stated?** Partially — F1 and verify dependence are
   stated (validator V2/V5, build §2–§3); the round-count exposure (E4.2) is not yet
   stated anywhere in the package and must be added for the owner's decision. F1 as
   qualified (E2) is acceptable.
5. **Packages' readiness?** Ready as *substance* once E1–E4 are carried as package
   text: the four full SHAs above (reproduced in the Ground truth section), the S6a
   confirmation with its qualified rule, the wedge UNKNOWN, residual risks ordered
   E4.1 > E4.2 > E4.3 > E2-F1 > E6. The packages license **two decisions only**: the new
   pins' go-basis and the restructure's confirmation. The sixth sitting needs its own
   Tier-3 proposal, re-pinned plan (E3), critic pass, and the owner's fresh go — the
   packages must say so in the ask.

## Checklist (1–10)

1. **Premises against the record — FINDING (E1, E2, E3).** The P1 PROVISIONAL grading
   is honoured (no package text claims an independent read-back — the PEM-live claim
   stays PROVISIONAL, P1's own status only; verified in build/validation wording).
   Nothing already answered is re-asked. The two overstatements are +48 B and the
   absolute S6a rule; the plan pins are stale.
2. **State the experiment runs in — PASS.** Descriptor stock between every pair of
   rounds (validator dynamics, slot-stock after S1/S2/VERIFY); verify reads PL1 RO
   with the descriptor already restored; triggers (counter guard, CPSR mask, tail
   `0x4005B8C4`) fire inside the armed 0x1008 hook long after boot/USB. F1 is the
   sole exception and is a failure report (E2).
3. **Conclusions vs evidence — FINDING (E1).** All outcome claims follow from what
   rounds can observe except the "+48 B measured" number, whose alternative (the
   variant might fit if gates were reorganised differently) is not separated — hence
   INCONCLUSIVE, consequence CONFIRMED. "Neither candidate proven" alternatives are
   correctly kept open.
4. **Controls and observation windows — PASS.** Address/base mutants bite (7 validator
   + builder mutants, incl. the ISB→ICIALLUIS swap); honesty-chain mutants (drop S1/S2,
   torn, forged record) all → verify F0; per-round 30 s ceiling + hook restored on
   every path. Wall-clock windows are modelled, not hardware-measured — carried as a
   limitation, not hidden.
5. **Misreadable outcomes — FINDING (E4.3, E2).** Slice-1 alone is misreadable as
   content proof (pre-declared reading must be the verify round's); F1 could be
   misread as a clean round-end (must be stated as the failure report); pre-write
   E1 (no L1 write, abort) is correctly pre-declared. Emulator-always-succeeds risk is
   covered by the §6 limitations (MCR NOPs, drop-not-fault).
6. **Harness/emulator assumptions — PASS with notes (E5).** No gate passes only
   because the harness was given expected values: the fake harness runs the real
   `run_round` transport; the descriptor-aware model is stated as a model; the two
   dormant builder-instrument defects are superseded by the validator's decoders.
7. **Hidden callers / runtime dispatch — PASS.** Not applicable to a "cold" claim:
   zero BL in both payloads, all branch targets in-span (re-derived by the validator
   and consistent with the builder's G2), tail `ldr pc` verified; the MRC question is
   settled by three decoders, not by an index.
8. **Tier and rules — PASS.** Tier-1 build only (nothing deployed, nothing sent);
   live use is Tier 3 by both reports' own statements; fail-closed
   (`SESSION_APPROVED=False`, go string pinned); `.brn` guard per round
   (`mod.brn_guard` via `guard()`, BRN GUARD re-guard on reconnect); no vendor
   0x1021–0x1026 usage introduced; store traces show only OUT + slot + slice span
   (slice) / OUT only (verify) — **no CodeSentry monitored-region write** (the
   T-371 fence is not approached; consistent with T-436b's fence finding on the frozen
   bytes); nothing stays armed during normal use (volatile window bytes, hook restored
   and verified per round).
9. **Failure modes and recovery — PASS with qualification (E6).** Every modelled row
   recovers by power cycle / battery pull (RAM-only, descriptor rebuilt from flash,
   stock key refilled from NAND); H13 is neither needed nor called. No row is
   recoverable by none of {power cycle, battery pull, reflash from menu, H13} — but
   that is a model claim, stated as such.
10. **Cost — PASS.** All verification here is offline and cheap (suites re-run in
   seconds); the only cheaper-closure item is building the +48 B variant to measure it
   (E1, optional). No cheaper live alternative exists: the next live round is itself
   the test for the wedge, and it is correctly gated behind the owner's Tier-3 go.

## What could not be checked, and why

- **Live/hardware behaviour** of any kind (MCR hardware effect, CPSR correctness beyond
  the static X3 audit, USB timeout behaviour, eviction timing): offline review only;
  the first live sitting remains Tier 3. This is a stated limitation, not a gap in the
  package.
- **The "+48 B" number itself:** closing it requires building the per-slice-memcmp
  variant, which neither the builder nor the validator did and this review did not do
  (read-only role). Graded INCONCLUSIVE; the consequence is what the decision rests on.
- **Linear beyond XHF-652:** orientation was taken from the `Research state` discipline
  (filtered sets, not a board dump); the owner's notes, build handoff and validation
  handoff comments on XHF-652 were read in full. Other issues/documents were not read
  beyond the pinned record; if the lead's packages rely on any other Linear state, that
  state should be re-checked at package time.
- **Trust inputs taken as held** (validator §Limitations, accepted as premises): the L1
  map, stock PEM, scan PAs (hash-checked), the low-12 invariants and run-4
  classification rule, and the live vehicle datum (seed+2 per 0x1008, counter
  discipline). None was re-derived here; none is contradicted by anything in the package.

## Residual risks, ordered (for the decision packages)

1. The wedge cause is UNKNOWN; the run-5 no-code-write datum is unexplained by either
   removed candidate; the next live round is the test (separate Tier-3 go).
2. Doubled round/pop count increases exposure to the unexplained USB-timeout class and
   lengthens the per-copy eviction window; per-round ceilings unchanged.
3. Content proof rests entirely on the verify round + REREAD — load-bearing, no bypass.
4. F1 ends remapped (loud failure, power-cycle recovery) — acceptable only as stated.
5. Recovery-by-power-cycle is a model claim, not a hardware proof.

*Offline, review-only. No Linear/Notion writes; no firmware bytes changed; nothing
executed on any camera; frozen payloads untouched. The lead answers each point in
writing; unresolved points go to the owner WITH the package.*

---

## Conversion check (lead's pass @ `dc225e3`) — 2026-12-16

**Converted verdict: SIGNED OFF — the decision packages proceed to the owner.**

The `dc225e3` diff touches one file (`research/plans/2026-12-16-dryrun-sitting1.md`,
+6/−3): the pin table and the ask. Verified against the files (full SHAs
re-hashed: slice `0414a294…`, verify `1b6877c5…`, driver `90330acd…`,
wrapper `aff14dd5…` — all match the plan rows exactly):

| Item | Status | Evidence in `dc225e3` |
|---|---|---|
| **E1** (consequence CONFIRMED, number INCONCLUSIVE) | **CARRIED** | Ask (line 202): "4 B spare — the consequence CONFIRMED; the per-slice-memcmp infeasibility NUMBER graded INCONCLUSIVE, not claimed as measured" |
| **E2** (qualified S6a rule) | **CARRIED** | Slice pin row (line 15): "no successful/E1/F0 round ends remapped; the F1 path is the LOUD failure report (the driver aborts; the power cycle clears)"; verify row (line 16) adds the honesty chain verbatim: "a slice's status 1 is NOT content proof — the verify + the REREAD are" |
| **E3** (re-pin) | **CARRIED** | Driver/wrapper rows replaced with the T-437 full SHAs; frozen payloads retained as the superseded ICIALLUIS-class reference (line 17); ask reframed as the two decision packages; "THE SIXTH SITTING IS ITS OWN TIER-3 GO — NOT licensed by these packages; its go string will be `OWNER-GO-T437-DRYRUN`" |
| **E4** (round-count exposure) | **CARRIED** | Ask: "6 swap rounds (8 run_rounds incl. pre-arms) doubles the pops and PEM-writes against the UNEXPLAINED run-5 wedge class, which the ISB/S6a fixes do not remove"; driver row (line 14) carries the 6-leg structure; wedge UNKNOWN + "neither proven — the next live round is the test" |
| **E6** (recovery as model claim) | **CARRIED** | Ask: "The power-cycle recovery is a model claim, not a hardware proof" |
| **E5** (cite the L-based census) | **ABSENT from the plan — NON-BLOCKING** | The plan carries no census citation (grep: no "L-based"/"MRC" census authority). The citation chain nonetheless exists in the record: validation `400b844` V1 carries the validator's own L-based decoder as authority, the build's fails-the-frozen gate is cited in the frozen-reference row (line 17), and this review's third decode is on file. No package text over-cites the builder's vacuous MRC-like branch. The lead may add the citation later as Tier 0; it does not hold the packages. |

Two non-blocking residuals noted for the record (not edits): (1) the build report §2
and Appendix F F-3 still contain the pre-correction "measured +48 B" string — the
packages now carry the INCONCLUSIVE grade, which was this review's condition; a future
errata line in Appendix F would close the loop for readers who go straight there.
(2) The original phase-1/phase-2 pin rows remain in the table above the new rows; the
superseded-reference row (line 17) now disambiguates them.

The two decisions the packages ask for — the new payload pins and the S6a
restructure's confirmation — are ready for the owner. The sixth sitting remains a
separate Tier-3 proposal with its own go.

---

## Sixth-sitting go-request delta check (`8abd1bf`, since `48a39f4`) — 2026-12-16

**Verdict: EDITS REQUIRED (narrow — two edits; everything else in the delta is ready).**

Delta scope verified: `8abd1bf` touches the plan only (+4/−1, stop-conditions block).
The pin rows were not touched by this delta and remain at the packages' approved state
(conversion check above; full SHAs re-verified there).

### (1) Wedge protocol — FAITHFUL, correctly placed ✅
The protocol sits in the stop-conditions block (plan lines 93–96), immediately after
the standing "no patch-and-rerun" rule, and carries the owner's rule in substance:
record EXACTLY which round and phase (leg, round index, op, from the log's last
lines), STOP, no re-run that night, recovery = power-off/battery-pull, round+phase =
the datum. This is the right place (the stop block, not an appendix) and the right
wording. PASS.

### (2) Plan vs approved pins — CURRENT, with one stale structure line ⚠️
Pin rows: slice/verify/driver/wrapper at the approved SHAs; frozen P1/P2 rows
disambiguated as the superseded ICIALLUIS-class reference. No stale hashes.
**But the same stop block still describes the superseded structure** (plan line ~88):
*"The SWAP leg: R40-P1 → R40-P2 → R60-P1 → R60-P2 (each copy's two phases sequential;
the remap live only across each seconds-wide inter-round gap — the S6a state)."*
That is the pre-T-437 shape the owner just replaced with per-copy
S1 [0,336) → S2 [336,451) → VERIFY and no inter-round remap. The pin rows say the
new structure; this line says the old one. The go-request plan must not carry both.
**Edit G2:** restate the SWAP leg line as the six-leg structure
(R40-S1 → R40-S2 → R40-VERIFY → R60-S1 → R60-S2 → R60-VERIFY; no inter-round remap;
wedge protocol applies to any round/phase, including pre-arm and read legs).

Button card: **CONFIRMED unchanged and independent** — the `8abd1bf` diff does not
touch the card (lines 159–177); its eight steps are owner UI/camera steps
(update screen → refusal → USB → unplug → menu → update → CANCEL → power off) that no
payload/driver byte change alters. The lead's "confirmed unchanged" holds. The
standing conditions (day-of attestation, owner at the camera, 3600 s host kill,
per-round 30 s ceiling, `.brn` ban, fail-closed) are present and current. The
"~93 rounds" in the kill note is now a slight under/over-count against the 6-round
swap phase — approximate and non-material; no edit required, but the go-request
message should not quote it as exact.

### (3) Go-request shape — ELEMENTS PRESENT, ASK MISSING ⚠️
Present: pins named (pin table, full SHAs) ✅; go string `OWNER-GO-T437-DRYRUN`
named (ask) ✅; fresh-log commitment ("its own log a NEW file") ✅; owner-at-camera +
day-of attestation (header + standing conditions) ✅; sitting-1-only / nothing-installs
scope (line 116 "NO INSTALL UNDER ANY OUTCOME", Sitting-2 section "NOT licensed by
this go") ✅; own Tier-3 character ("ITS OWN TIER-3 GO") ✅.
**Missing: the ask itself.** The plan's closing ask (line 202) still asks for the
already-granted decision packages ("two decisions, NOT a sitting go") and states the
sixth sitting is "NOT licensed by these packages" — true, but the plan now needs to
*request* that sitting's go. As written, the owner receiving this plan is asked to
re-decide the packages, not to grant `OWNER-GO-T437-DRYRUN`. **Edit G1:** close the
ask with the sixth-sitting go request in the owner's own terms: the four pins, the go
string, a NEW log, owner at the camera + day-of attestation, sitting-1-only with no
install under any outcome, and the wedge protocol as a standing condition. Suggested
closing: *"THE ASK — THE SIXTH SITTING'S GO (`OWNER-GO-T437-DRYRUN`), and why: the
payload/driver bytes changed since the fifth go (the T-437 S6a rebuild — real ISB,
self-contained slice/verify rounds), so the prior go is void by the pinning rule;
the packages above are owner-approved. Your Tier-3 go for this exact plan on these
exact pins — sitting 1 only, nothing installs under any outcome, the wedge protocol
standing; the camera stays off and stock until that go."*

With G1+G2 applied (both Tier-0 plan edits), this check converts to **READY**
without further review. Nothing else in the delta blocks the go request.

---

## G1+G2 conversion check (lead's pass @ `e45f6d2`) — 2026-12-16

**Final verdict: READY — the go request proceeds to the owner.**

- **G2 CARRIED:** the stop block's structure line now reads the T-437 shape —
  per-copy S1 [0,336) → S2 [336,451) → VERIFY, six self-contained swap rounds,
  "no successful or cleanly refused round ever ending remapped" (the qualified rule),
  the inter-round live-remap state ELIMINATED, F1 the loud abort. The stale P1/P2
  two-phase line is gone; the block now agrees with the pin rows.
- **G1 CARRIED:** the closing ask is now the sixth-sitting go request itself —
  `OWNER-GO-T437-DRYRUN`, "your Tier-3 go for the sixth dry-run sitting on the
  approved pins" (slice `0414a294…`, verify `1b6877c5…`, driver `90330acd…`,
  wrapper `aff14dd5…`), candidate/tooling unchanged, wedge UNKNOWN with eyes open,
  wedge protocol STANDING, button card's eight steps unchanged, a NEW log,
  day-of attestation, owner at the camera, 3600 s kill, sitting 1 only,
  NO INSTALL under any outcome, the only flash path the forbidden O-VIOL engine
  firing. Every element the owner's conditions named is in the ask.

Conversion on the stated path: G1+G2 applied → **READY**, no further review. The
go request may proceed to the owner as the sixth sitting's own Tier-3 decision.
