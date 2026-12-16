# Plan-critic sign-off — T-433/T-434 build package (the last gate before the dry-run plan reaches the owner)

**Role:** `plan-critic`. **Date:** 2026-12-16. **Mode:** Tier 0, offline,
read-only except this report. No camera, USB, flash, build, or Linear write.

**Package under review (all read + re-run by this critic):**
artifacts `build/payloads/t433_swap_p1.bin` (472 B,
`60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed`),
`t433_swap_p2.bin` (472 B,
`66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4`),
quarantined `t433_swap_code-OVERSIZE.bin` (688 B,
`cddd9610e63763c8709323627fee2698b70889f63a31091710c14a08f269001c`);
driver `scripts/patches/t433_session_driver.py`; design
`research/patches/T-430-swap-design-rev2.md` (App A–E);
validation arc `T-433.md` / `T-433b.md` / `T-433c.md` / `T-434.md` /
`T-434b.md` + one-item confirmation (`8ee01f0`); build report
`research/patches/T-433-build.md`; harness
`tests/t433-roundtrip.py`, `tests/t434-session.py`,
`tests/t434-counterproof.py`.

**Critic re-runs (ground truth, this review):** both payload SHAs
recomputed from files — match the T-433c pins bit-exactly (472 B each);
`--simulate` 24/24; `t433_gates.py` 75/75; `t433-roundtrip.py` PASS
(P1 status=1/remap-live, P2 status=1/restored-stock, both phases
transported byte-exact); `t434-counterproof.py` 17/17;
`t434-session.py` ALL PASS (nominal + 6 negatives). Prior probes
re-run green where they are closure signatures (U4 counter-aware and
FLAG inversions noted below). Stale-prose grep over design/build/driver:
clean (only changelog self-descriptions survive). No Linear read beyond
what the validations cite; no other agent's files touched.

## Verdict: EDITS REQUIRED (narrow — one code edit + §4.7 restatement; then READY)

The build package is decision-ready in substance: the frozen payloads
are confirmed, the counter-aware session proof is genuine, the arc is
honest, and the residuals are quantified. It is **not** signable as-is
for two reasons, each small (E1 blocking on abort discipline, E2 on
the gap the plan must state correctly) plus one plan-pinning point
(E3) that must be in the dry-run plan, not in the owner's Tier-3 go,
before the go is issued. E1–E3 are below with concrete fixes; none
requires a new validation *pass* beyond the stated re-proof sweep
(E1) and grep sweep (E2), and none touches a frozen payload byte.
With E1–E3 landed and logged, my verdict becomes **SIGNED OFF** and
the lead may write the dry-run plan from it. If E1 is deliberately
not fixed, it must travel to the owner as an unresolved abort-discipline
gap inside the go decision (see E1 severity rationale).

---

## Findings (numbered, by severity)

### Blocking

**E1 — Read-leg hook-restore failures are never gated: `_read_round`
returns a dead `restore_ok` and every read-leg caller discards it.**
*(blocking on abort-by-default; fix is small and re-provable)*

In `t433_session_driver.py`, `_read_round` (line ~444) does
`restore_ok = False` at the top, returns `(…, restore_ok)` on every
path (now always `False`), and only then — in `finally` — computes the
real `restore_ok = restore_and_verify(mod, io)`. The returned tuple
was already constructed, so the real value is lost; callers
(`pre_arm`, `_harvest_context`, `leg_r0`, `leg_gonogo`, `_read_span`
→ `leg_reverify`/`leg_reread`/`leg_doubleread`) all read `…, _ok = …`
or `…, _ = …` and never branch on it. The same pattern holds in
`_sweep_round` (`finally: restore_and_verify(mod, io)` — result
discarded). Concretely: a failed hook restore during R0/SCAN/GONOGO/
REVERIFY/REREAD/DOUBLEREAD prints `HOOK RESTORE FAILED` and the
session **continues** (REREAD/DOUBLEREAD can still return PASS and
`real_run` can return rc 0), leaving the hook armed into the owner's
menu-verify step — exactly the "armed during normal use" state Tier-3
forbids, and a direct breach of abort-by-default. Swap legs
(`run_round` + `leg_swap`) **do** gate this correctly (real restore
in the record + `SWAP_RESTORE_FAIL`), which is why the validators'
U4 (`hook_restore` recorded, "failed restore → FAIL") passed: the
negative tested *recording* on the already-gated legs, not gating on
the read legs. I re-checked: no read-leg caller tests the third
tuple element.

*Severity rationale:* not a brick path (power cycle recovers; restore
failure means the RMW verify mismatched, which itself is a fail-closed
signal) — but the sitting's defining discipline is abort-by-default
with nothing left armed, and the code's own docstring claims
"restored and verified on EVERY path" while gating it on only some.
The owner must not be asked to go on the strength of a docstring the
code contradicts in exactly this case.

*Suggested change (concrete):* (a) make `_read_round` return the real
`restore_ok` (compute in `finally` and return it, e.g. via a holder
variable assigned in `finally` and returned after); same for
`_sweep_round` (return a third element or a status suffix `SCAN_RESTORE_FAIL`);
(b) gate every caller: `pre_arm` → `PREARM_REFUSE`, `leg_r0` →
`R0_FAIL`, harvest → `SCAN_FAULT`, `leg_gonogo` → `GONOGO_FAULT`,
`leg_reread`/`leg_doubleread` → FAIL (rc 9), sweep → `SCAN_*` status;
(c) add one fake-link negative per leg class (R0-restore-fails → rc 10;
REREAD-restore-fails → rc 9, never rc 0); (d) re-run
`t434-counterproof.py` + `t434-session.py` + `--simulate` + gates and
log crate. No payload byte changes; no re-derivation. Until then the
package's "nothing left armed" claim is overstated for the read legs.

### Should-fix

**E2 — §4.7's swap→verify gap no longer matches the implemented leg
tail: REREAD + DOUBLEREAD add ~8 read rounds between the second
restore and the owner's menu verify, and §4.7 still says "immediately
followed … then … immediately".**
Design §4.7 ("payload-side gap is zero extra steps; owner navigation
is seconds to tens of seconds") was written when the tail was
restore → re-read → verify. The shipped tail is restore → REREAD
(4 rounds: 2 spans × 2 rounds each) → DOUBLEREAD (4 rounds, same) →
menu verify. That roughly doubles the host-side interval in which a
page reclaim / fragment replacement can void the window (O-REF),
and the log's "wall-clock from second-copy restore to verify start"
must measure the *actual* interval, not the prose's "immediately".
Outcome grading is unaffected (missed window = benign O-REF, never
flash), so this is not blocking on safety — but the plan must not
carry a gap bound the code doesn't implement, and the owner's success
expectation (how likely O-SEEN is) depends on it.

*Suggested change:* one prose edit in §4.7 + Appendix E #2 note: state
the gap as "second restore → REREAD(4) → DOUBLEREAD(4) → owner menu
verify", restate the hard bounds in that light (one reclaim + 3 loads
still bound the mechanics; the underestimate is in the *estimate*,
which the design already declines to rate per critic F7), and require
the session log to record restore→verify wall-clock including both
legs. Grep-sweep §4.7 for "immediately followed" after the edit.

**E3 — The plan must pin how `real_run` is invoked; `--run` never
calls it.**
`main()` `--run` returns 70 (`SESSION_APPROVED is False`) in Tier 1
and would return 71 if the flag were true — it never calls
`real_run`. The session suite invokes `real_run(mod, io, link,
owner_pem)` by import. The design + Appendix D describe `real_run`
as "the live path" but the package never pins the invocation wiring
(import site, owner-PEM source — the owner's file, never committed —
link object) that a Tier-3 go would actually authorize. A dry-run
plan that says "run the driver with the go string" would be
unexecutable as written, and any camera-side invocation change after
the go is a go-voiding delta under the pinning rule.

*Suggested change (plan-carry, not a build edit):* the dry-run plan
must state the exact invocation (e.g. "import
`t433_session_driver.real_run` with `owner_pem` from the owner's
verified 451 B SPKI file (SHA pinned) and the live link; CLI `--run`
is the fail-closed stub and is not the live path"), pin the driver
SHA + the three payload SHAs + the two vehicle SHAs + candidate SHA
in the go, and note that `SESSION_APPROVED` stays `False` in the
committed file (the go authorizes the import path, not a file edit).
If the lead prefers `--run` to be the live path, that wiring is
itself a camera-side driver change needing validator re-confirmation
+ byte-identical transcript — not to be decided inside the plan.

### Notes (plan must carry; no code edit)

**N1 — Phase-2 F1 remains INCONCLUSIVE-by-unmodelled-fault (fail-closed).**
The restore-verify-mismatch path (`P2 F1`) is statically present but
unreachable in the RAM model (stores always land); validators grade it
so. The plan must state it as unproven-live rather than omit it.

**N2 — Read-leg 30 s ceiling is not enforced.** `run_round` checks
`breach()`; `_read_round` / `_sweep_round` do not measure per-round
wall-clock at all. The 62-chunk SCAN and the REREAD/DOUBLEREAD rounds
therefore have no per-round abort. Unlikely to matter (sweep is a
bounded 2 MiB loop; a hung transport is also fail-closed by the link),
but the plan must not claim "per-round 30 s breach ⇒ abort" for
legs that don't implement it. Fix (if wanted) is a 3-line
`t0/t1 + breach` in `_read_round`/`_sweep_round` mirroring
`run_round` — optional, with re-proof.

**N3 — `PHASES` is the order, not the proof.** `PHASES` now correctly
reads `R0, SCAN, REVERIFY, GONOGO, SWAP_*, REREAD, DOUBLEREAD`, but
only `real_run`'s call order + `t434-session.py`'s order assertion
are the evidence. The plan must cite the executed order (with
DOUBLEREAD last) from the counterproof, not from the constant.

**N4 — Session pins rest on the counter-aware harness, not on
hardware.** The counterproof (17/17) + session suite prove the
driver logic against a counter-aware model + ARM emulation of the
vehicles (T-422/T-424 gates for the vehicle bytes). `t434_fake`'s
`L1[0x3F0]` pre-check remains harness-asserted. Appendix E (a) says
this; the plan must repeat it verbatim and pin vehicle SHAs now,
session behavior only on that proof (validator flag (a)).

**N5 — Final candidate SHA is PENDING by design.** Unsigned +
signed-data are built and hashed (`e122442d…`, `3c826ab5…`); the
final `t433-resigned-stock.dat` SHA is null until the owner generates
the keypair, signs, splices, and prints `Candidate passed the
offline verify` on the exact bytes. The plan must sequence that
offline step *before* the sitting-1 go and pin the resulting SHA in
the go — the package cannot be "complete" past that point, and the
plan must say so.

---

## Answers to the review questions

**Q1 — Owner's binding requirements, met in the artifacts?**
Yes on all three, with E1 as the one abort-discipline gap inside
requirement 3 (not a requirement miss).

1. *Full-PA + pattern-class (O1):* met. `classify_hits` implements
   the §4.2 rule exactly (PEM↔B64 pairs as the unit, exactly-one,
   B64 companions never OTHER pollution, context-decidable
   PAGE/FRAGMENT/HEAP, indeterminate ⇒ OTHER, HEAP counts toward
   ≤4 but satisfies nothing, window-range check makes low-byte-only
   input fail) and `real_run` now harvests R-final context and calls
   it on every hit (`leg_scan` → `classify_hits(hits, context)`),
   logging `{full PA, pattern class, L1 idx}` per hit. The
   pattern-class byte is derived host-side from the proven sweep
   output (no new payload bytes), recorded as a deviation in the
   build report — validators confirmed the derivation is fail-closed
   and the nominal + 5 negative cases re-proven. The T-427
   low-byte limitation is fixed, not waived.
2. *Go/no-go on the swap's own boot (O2):* met. `leg_gonogo`
   implements Row-5-first with the T-420 §2.3 table + §2.4 go rule
   (CPU1 bit 6 + CPU0 `0x6040` + shareable/cacheable target),
   runs LAST among new-address reads (`R0 → SCAN → REVERIFY →
   GONOGO` in `real_run`, i.e. after all advisory reads), and the
   2026-12-15 GO is not carried as evidence. The leg-order
   inversion (validator flag (c)) is settled: the design's order
   is the validated one and `PHASES`/build §4 now agree with it.
3. *In-session re-verification before any write (O3):* met in
   structure. Low-12 invariants (`0x000`/`0x33E`) are enforced
   in-payload pre-remap (F1 fixed in the bytes); the blocking
   pre-arm (stock PEM `51527686…` SHA-pinned + slot word through
   live translation, per copy immediately before phase-1) is real
   code, fail-closed both directions, and correctly distinguished
   from the advisory REVERIFY leg (the two are not conflated since
   T-434). E1 is the one place where "before any write" discipline
   leaks (read-leg restore not gated) — hence EDITS REQUIRED, not
   SIGNED OFF, on this item alone.

**Q2 — Arc's honesty: anything laundered or papered over?**
No. I checked for laundering across all five passes and found the
opposite pattern: the arc is unusually candid, and the validator
probe inversions are genuine closure signatures.

- *STOP honored at each firing:* the 688 B > 472 B STOP
  (`df3ea3b`, quarantine `cddd9610…9001c` + manifest STOP) is
  preserved through every subsequent commit (file + manifest
  untouched, re-verified here). The two-phase variance is recorded
  as the lead's option-2 decision with measured 472+472 (Appendix C),
  not backdated. The T-433b FAIL (pre-arm nonexistent, driver
  `NameError`, 496 B zeroing, PEM truncation) and T-433c FAIL
  (pre-arm wrong descriptor + `stock=owner` placeholder, P1-only
  round-trip) are recorded in full — the T-433c validator's
  "stop-and-restructure" note is quoted in the record and the
  restructure (fresh session, six units, frozen payloads) is
  traceable in Appendix D.
- *Escalation stated and not needed:* T-434b explicitly records
  "no new code defect; driver-level rebuild not triggered" and the
  deeper-escalation condition was real (three consecutive
  stub-thin passes). The closure pass's read-leg no-op was caught
  by the validator's own counter-aware fake (validator-authored),
  not hidden by the builder's harness. Probe inversions
  (U4 counter-aware, 3 FLAG probes) were verified by their author
  to detect closure, with the one masking caveat (FLAG-order
  hid the DOUBLEREAD prose denial) recorded and then covered by
  `t434b-c2.py`.
- *Quarantine and pins:* the oversize binary and STOP record
  survive; `T-433-build.md`'s stale header sentence (describing
  the STOP at `df3ea3b` on `7554c86`) is flagged as hygiene by the
  validator, not used as a pin — the manifest + file SHAs are the
  pins, and I re-verified them from the files (not `git diff`,
  which is vacuous on git-ignored payloads — T-434's freeze note).
- *TOCTOU residual honestly carried:* yes — this is the arc's
  strongest honesty signal. The probe (non-stock span at
  low-12-valid PA, stock L1 ⇒ P1/P2 report 1/1) was reproduced
  on the shipped bytes in both T-433c and T-434, the
  "bounded by low-12 + L1" claim was explicitly withdrawn for the
  content case ("low-12 + L1 bind the *location and section*,
  never the *bytes*"), the TTBR subsumption bounded to pre-arm
  time, and the worst case stated as transient 451 B in-RAM
  corruption of one 4 KiB page (no `writepage`, no flash, F0
  restore path, power-cycle clears). It is carried as a quantified
  residual under stop discipline, never as a closure claim.
  One residual overstatement was found and fixed in-pass (S6a
  "inert" in §3.1/AppC); the current S6a row reads UNMEASURED
  exposure + bounded unknown, which I verified against the bytes
  (zero `mrc`, no span-content compare — no in-payload PEM-head
  layer exists, and the design now says exactly that).

**Q3 — Plan's required contents: does the record have everything
the dry-run plan must state?**
Almost — the pins, outcome table, S-states incl. S6a, button
procedure, and stop conditions are all in the design + appendices
and the driver implements them. The plan must additionally carry,
by name, the following, and the record as it stands lacks (a)
and (e) as first-class plan text:

- (a) **Counter-aware re-proof as session-pin evidence** (vehicle
  SHAs pinnable now; session behavior only on
  `t434-counterproof.py` 17/17 + `t434-session.py` incl.
  DOUBLEREAD) — stated in Appendix E, must be repeated in the
  plan (N4).
- (b) **R0 leg's CP15 limit** — stated in `leg_r0` docstring +
  Appendix E (b): host-side descriptor pins only, CP15 list
  unclosed, no CP15 verification may be claimed. Honest; the plan
  must state the capacity limit, not the design's full R0 list.
- (c) **Vehicle-SHA vs session-pin evidence split** — same as
  (a); vehicle payloads (`t422_read_code` `79f8e71d…`,
  `t424_sweep_code` `468c6a1b…`, P1/P2 frozen) pinned by the
  T-422/T-424 gates + T-433c bytes, session behavior only by the
  counterproof. Appendix E (a) covers it.
- (d) **Owner's keypair commands** — in §6.1/§6.2 + manifest
  `owner_signing_command` + `sitting_1_go_gate` (genpkey →
  pubout → dgst-sign → splice → verify, `Candidate passed the
  offline verify` on exact bytes). Complete on the record; the
  plan must sequence it before the go (N5).
- (e) **Go-blocking bench items** — named in `T-433-build.md`
  §6 ("C2 visual criterion + key-leave residual as GO-BLOCKING
  bench items") and in T-431/T-432, but only as pointer lines.
  The plan must carry them as *blocking conditions*, not
  background: (i) the C2 criterion — the exact on-screen
  rendering of the SetupMenu `BrokenFW!` at priming, the
  eStage=2 VerMsg state-change (major/minor-only `2.00 -> 2.00`
  wording note, §4.6) and the dismiss-and-back-out keypresses,
  bench-confirmed; (ii) the key-leave `+0x44` residual — RAM slot
  INCONCLUSIVE, bounded (no ROM writer, UI thunks only,
  T-431 §8), carried so the owner's RETURN/CANCEL choice is
  never justified by it. Neither is validated offline; both
  block the go until bench-confirmed or explicitly accepted as
  residuals by the owner.
- (f) **Button procedure with on-screen cues** — §4.6 table
  (eStage=1 OK / eStage=2 CANCEL / eStage=3 never-entered + O-FORBID
  / O-VIOL split + stop-on-mismatch + "no other events") is
  complete and T-432-validated. The plan must reproduce it
  verbatim on the session card.
- (g) **Outcome table + S-states + stop conditions** — §8
  (candidate-aware, O-PRIME/O-SEEN/O-CANCEL/O-FORBID/O-VIOL/
  O-REF/O-OLDERVER/O-GATEFAIL/O-COPYFAIL/O-BROKENFW/O-AB) +
  §3.3 S0–S6/S6a + §8 F1–F10 + stop list. Complete. Subject to
  E2's gap restatement (the log must record the actual
  restore→verify wall-clock including REREAD+DOUBLEREAD).

**Q4 — Residual risks for the owner's go decision (all before he
decides, not buried):**
In the order the owner should read them:

1. **TOCTOU quantified residual (§4.4 item 2, §9-adjacent).** A
   post-pre-arm eviction that *reallocates* the page to another
   file's cache presents a low-12-valid, stock-L1, non-stock span
   on which P1/P2 report success and the swap writes 451 B of
   owner PEM into the wrong page (transient 1-page RAM corruption,
   discarded on reclaim, no flash; verify may pass-on-wrong-page
   or refuse O-REF/O-BROKENFW; in-gap change between P1 and P2
   → F0 restore-first). Probability unrated (bounded by one
   reclaim + 3 loads in the seconds-wide window). This is the
   single largest technical residual and must be in the go
   request, not just AppE.
2. **S6a inter-phase state.** CPU0's view of one 1 MiB section is
   PL1-RW across each P1→P2 inter-round gap (seconds). Recovery
   (power cycle) and no-flash are proven; *inertness* is
   UNMEASURED — the APP never writes the Linux window is a
   bounded unknown, not a proof. If the inter-round gap exceeds
   the plan's bound, stop discipline applies. The owner should
   know the live legs are slower than the shorthand suggests
   (~85 rounds in the full session incl. REREAD+DOUBLEREAD; E2).
3. **Key-leave `+0x44` bounded link (bench item, T-431 §8).**
   The key-leave indirect (`+0x44` slot) is PARTIALLY PROBED:
   all ROM writers store UI thunks, no builder sets it for the
   three SetupMenu keys, but the RAM value at run time is
   formally INCONCLUSIVE. It does not affect the cancel leg's
   write-free census; it bounds what the owner may conclude from
   a Return press (which is forbidden anyway, O-FORBID).
4. **Unmeasured visual criterion (bench item, T-432 C2).**
   The exact rendering of `BrokenFW!` at the SetupMenu state and
   the eStage=2 VerMsg state-change are not in held plaintext;
   the owner has seen `BrokenFW` live (X115) but the dismiss
   keypresses + the `2.00 -> 2.00` cue are bench-confirmed, not
   code-proven. The go must be conditional on bench confirmation
   or on explicit owner acceptance of the uncertainty.
5. **E1 abort-discipline gap.** Until fixed (or explicitly
   accepted), a read-leg restore failure would not abort the
   session and could leave the hook armed into the menu verify.
   This must be fixed (preferred) or stated in the go request.
6. **R0 CP15 limit + P2 F1 + read-leg ceiling (N2–N4).**
   No CP15 verification is claimed; P2 F1 is unproven-live
   (fail-closed); per-round ceiling is enforced only on swap
   legs. None is a go blocker once stated in the plan; all three
   are reasons O-SEEN cannot be over-read if it succeeds.

**Q5 — Readiness: complete, honest, decision-ready?**
With E1–E3 as above, yes. The package asks the right question
(dry run ends at confirm + CANCEL + power off; sitting 2 its own
go), rests on checked premises (T-428 kill criterion NONE FOUND
bounded, T-429 both-copies + benign fail, descriptor exactness,
recovery story confirmed F104/F105/CurrVer, candidate-aware
grading with the inversion closed), and cannot misread its own
outcome beyond the residuals it names (torn-key bounded by
complete-PEM + memcmp with the `+0x80` writer UNKNOWN carried;
O-SEEN requires pinned hash + verify + version + confirm +
CANCEL + power off; every misreadable branch has its own
pre-declared row). The validators' READY is sustained on the
code; my EDITS REQUIRED is the narrow, honest delta for a
gate the validators did not test (read-leg restore gating) and a
gap the closure added (DOUBLEREAD) without restating §4.7.
Land E1–E3, re-sweep, and I sign.

---

## Checklist (AGENTS.md plan-critic checklist)

1. **Premises against the record — PASS** (with E1 as the one
   false premise: "hook restored and verified on EVERY path"
   is false for read legs per the code). Foundation facts
   (T-428/T-429/T-431/T-432) are still true and correctly cited;
   no answered question is re-asked. The T-433c prompt's "456 B"
   premise was already refuted by the validator (file truth
   472 B `66147bc2…`) and is correctly carried since.
2. **State the experiment runs in — PASS.** Targets exist only
   after priming; the session primes, scans, and aborts if
   residency does not reproduce. Reader (CPU1 Linux) and writer
   (CPU0) are both in-session; coherence is a named gate (§4.3
   + §5 abort default), never assumed.
3. **Conclusions vs evidence — PASS** (subject to E2). Each
   outcome row follows from what the round observes; O-SEEN's
   six-part requirement cannot be satisfied by the wrong file,
   a torn key, or a stale copy without naming its row (O-REF /
   O-BROKENFW / O-OLDERVER). E2's gap restatement is needed so
   the *likelihood* of O-REF is not over-read from §4.7 prose.
4. **Controls and observation windows — PASS.** Negative
   controls are carried (stock-hash pre-arm, full-word L1,
   two-directional candidate cross-check, address/base mutants
   at every change, counter-seed + status/count acceptance on
   every read leg). A "clean" result is never claimed from a
   short window: REREAD + DOUBLEREAD double-read the spans
   before any menu step.
5. **Misreadable outcomes — PASS.** Full buffer, early-firing
   trigger, stale value, timer, and emulator-always-succeeds
   classes each have a pre-declared reading: stale read bytes
   → `READ_STATUS` (never data); dead sweep → `SCAN_STATUS`;
   in-gap eviction → F0 restore + O-REF; torn key → abort verify
   step; broken seed → rc 10 (not a silent pass). The
   counter-blind fake class that fooled T-434 is now
   counter-aware (17/17 both directions).
6. **Harness and emulator assumptions — PASS** (with N4).
   No gate passed only on harness-supplied values: payload
   grades rest on two independent interpreters agreeing on the
   shipped bytes, the round-trip transports both phases through
   the real `wr_data_exact` with readback and emulates
   transported bytes, and mutants are compared-ADDRESS/BASE
   patches on the real binaries. The emulator model itself
   (MCR/cache/TLB/CPU1 NOPs, TTBR unmodelled) is stated as a
   blind spot in every pass — the plan must repeat it (N4).
7. **Hidden callers and runtime dispatch — PASS.** The
   kill-criterion, target-set, and cancel-closure claims rest
   on broadened censuses (whole-slice any-cond scans, pointer/
   movw/BLX censuses, 17-caller copy census, 555-func closure);
   the one formally INCONCLUSIVE residue (RAM-resident dispatch,
   key-leave `+0x44`) is carried with immateriality/bound
   arguments and bench-item status, never converted to a proof.
8. **Tier and rules — PASS** (subject to E1). Two sittings,
   each live step Tier-3 with its own go on exact hashes,
   `.brn` guard + day-of attestation, `SESSION_APPROVED=False`,
   go-pinning (camera-side change voids the go), no
   `0x1021–0x1026`, no COLDDATA `[0x000,0x400)` writes, no
   CodeSentry interaction, no protected region / first-stage
   touch, nothing armed after (once E1 is fixed). Abort-by-default
   is the stated discipline at every gate.
9. **Failure modes and recovery — PASS.** Every S-state
   (S0–S5 + S6a) recovers by power cycle; no state writes
   flash; the flash-leg headline (verifier-reject boot loop
   recoverable by *none* of power cycle / battery pull / menu
   reflash / H13) is stated verbatim-first (§6.4) and not
   relaxed. The one unrecoverable-in-this-design outcome (mid-
   NAND-write cut during sitting-1 violation O-VIOL(b)) is
   correctly split from the pre-crossing CANCEL-safe case and
   graded as incident, not outcome. Nothing here is
   recoverable-by-none outside that explicitly-stopped case.
10. **Cost — PASS.** No cheaper route to the same answer: the
    swap question is inherently live (per-boot PAs, per-boot
    SMP/ACTLR, per-boot eviction). The only cheaper offline
    items (R1 writer enumeration — now CLOSED by T-428b;
    bench visual criterion) are correctly staged as Tier-0 /
    go-blocking bench items, not as sitting substitutes.

## What I could not check

- **Live SMP/ACTLR, swap-boot full PAs, eviction timing, the
  inter-phase CPU0-RW exposure in situ:** undecidable offline
  by definition; the design correctly leaves them to the
  session's own gates (SCAN, GONOGO, pre-arm) and grades misses
  benign. My review re-verified the gates exist and bite on
  fakes; it cannot verify they bite on hardware.
- **Cache/TLB/CPU1 coherence on hardware:** MCR is NOP in every
  interpreter (validators + gates + my re-runs). PoC ordering
  is proven logically; hardware visibility is proven only by
  the post-swap verify observing the owner key (O-SEEN) or by
  NO-GO abort. The plan must not read harness green as
  hardware green (N4).
- **Bench items (C2 visual + key-leave):** I did not bench-
  confirm the dismiss keypresses, the `BrokenFW!` rendering,
  or the eStage=2 cue, and did not probe the `+0x44` RAM slot
  live. Both are carried above as go-blocking bench items for
  the owner, not closed here.
- **Linear:** I relied on the validators' Linear citations
  (XHF-680, XHF-681, XHF-677, XHF-679) and wrote nothing there.
  The frozen Notion/Markdown ledgers were not edited (per
  guardrails); GitHub reports + this critique are the record.

---

*Critique only. The lead answers each point in writing (accepted
and fixed, or rejected with reason); unresolved points travel to
the owner WITH the package. No plan rewritten, nothing sent to
the camera, no other agent's files touched. Payload/device
examples above are analysis targets, not instructions.*

---

## Re-verification (2026-12-16, E1/E2 disposition @ `0b376cb`)

**Verdict: READY — the package proceeds to the dry-run plan.**
The builder's fix (`0b376cb`, 3 files) lands E1 and E2 exactly as
specified in this critique, with no payload byte changes and no
new validation pass. I re-verified each item below from the
diff + by re-running the session scenarios myself (read-only;
no Linear, camera, or file edits by me beyond this appendix).

**E1 — CONFIRMED fixed structurally, not patched over.** In
`_read_round`, the body is extracted to `_read_round_body`
(returning `(status, data)` only); the wrapper runs
`box["res"] = _read_round_body(…)` in `try`, sets
`box["restore_ok"] = restore_and_verify(…)` in `finally`, and
builds the returned tuple *after* the finally from the holder —
the returned value cannot be lost post-return (the original
dead-assignment class is eliminated by construction, and
`_sweep_round` gets the identical treatment with
`(status, hits, restore_ok)`). I re-derived the holder chain
in the diff: no caller-visible path constructs a tuple before
the finally; the only surviving `restore_ok = False` local
initials are inside `_read_round_body` (data path, not the
wrapper's return). Caller gating (all confirmed in the diff):
`pre_arm` → `PREARM_REFUSE` (+`restore` field);
`_harvest_context` → `SCAN_FAULT` context-None on either
round's `not ok`; `leg_scan` → `SCAN_RESTORE_FAIL` (rc 7);
`leg_r0` → `R0_FAIL` rc 10; `_read_span` → `READ_RESTORE`
(data None) → `REREAD_FAIL`/`DOUBLEREAD_FAIL` rc 9;
`leg_reverify` → `REVERIFY_FAULT` (hook failure *not*
advisory) → `real_run` rc 9; `leg_gonogo` → `GONOGO_FAULT`
rc 8. My own re-runs: `--simulate` 24/24, gates 75/75,
round-trip PASS, counterproof 17/17, `t434-session.py` ALL
PASS (nominal 93 rounds + 6 prior negatives +
`restore-negatives`: one failed restore per leg class aborts —
R0→rc 10, SCAN→rc 7, REVERIFY→rc 9, GONOGO→rc 8, SWAP pre-arm
pre-arm→rc 6, REREAD→rc 9, DOUBLEREAD→rc 9, never rc 0).
The per-leg-class ordinals are calibrated live from a probe
run (`ProbeMod.first`), not hardcoded — the negatives are
sensitive in both directions (the never-fail calibration
returns rc 0). E1 blocking is therefore closed. Caveat
carried below is not E1-regressing: a body *exception* still
propagates after the finally (never a silent pass) — same as
before, fail-closed, and normal failure statuses never raise.

**E2 — CONFIRMED restated to the implemented tail.** §4.7 now
names restore → REREAD (4) → DOUBLEREAD (4) → owner's menu
verify, withdraws "immediately followed", and requires the
session log to record restore→verify wall-clock *including*
both legs against measured per-round durations (Appendix E
row 4 records it). `grep "immediately followed"` over the
design is clean except the AppE row-4 sentence describing the
withdrawal itself. The estimate/hard-bounds split (one
reclaim + 3 loads; likelihood unrated) is restated in that
light as specified. E2 closed.

**Freeze — CONFIRMED.** Diff `2f6cb9b..0b376cb` touches
exactly 3 files (`T-430-swap-design-rev2.md`,
`t433_session_driver.py`, `tests/t434-session.py`); both
payload SHAs recomputed from files at `0b376cb` match the
frozen pins (`60abdfb6…`/`66147bc2…`, 472 B each). The
stated path ("one small code edit + §4.7 restatement, then
READY; no payload byte changes, no new pass") is honored.

**N2 ceiling — CONFIRMED applied in-pattern.** `_read_round`
and `_sweep_round` now measure `time.time() - t0` post-trigger
and return `READ_CEILING`/`SCAN_CEILING` on `breach(30s)`
mirroring `run_round`. My N2 note is closed by implementation,
not merely promised.

**Plan-carry (unchanged, must be in the dry-run plan):** E3
(`--run` never calls `real_run` — pin the import invocation
+ SHAs in the go); N1 (P2 F1 INCONCLUSIVE-by-model,
fail-closed); N3 (`PHASES` ≠ proof — cite executed order +
counterproof); N4 (session pins = counter-aware harness, not
hardware); N5 (final candidate SHA PENDING until owner
offline-sign + `Candidate passed the offline verify` on exact
bytes); plus the Q3(e) go-blocking bench items (C2 visual
criterion; key-leave `+0x44`) and the Q4 residuals (§4.4
TOCTOU, S6a UNMEASURED, R0 CP15 limit) verbatim from above.
With those in the plan, the dry-run plan may proceed.

*Re-verification only. The lead owns canonical grades and the
Linear record; nothing here was sent to the camera and no
other agent's files were touched.*

---

## Dry-run plan review (2026-12-16, the plan @ `3067754` — the
plan-critic gate before the owner)

**Artifact:** `research/plans/2026-12-16-dryrun-sitting1.md`
(@ `3067754`, 135 lines, Rev 1). Reviewed as the owner will
read it, with every hash re-derived from the files and every
citation spot-checked against the design + critiques above.
**Verdict: EDITS REQUIRED** (narrow plan-only edits, no code,
no payload, no re-validation; all pins verified correct — the
defects are in how the plan tells the owner to execute and
grade, exactly the class this gate exists to catch).

The plan asks the right question, carries the procedure
faithfully, and cannot brick the camera on any of its own
instructions. But it contains one execution gap (the signing
chain is incomplete as written), one outcome misread
(opposite direction from the T-430 design inversion), one
false count, and one evidence statement I required before
READY that never made it into the plan. Each is small; the
owner must not be given a plan he cannot execute as written.

### Findings (numbered, by severity)

**F1 (should-fix, execution) — The owner's offline prep is
incomplete as written: no splice step, no actor, no final
artifact, no card copy.** The `sh` block (lines 20–28) runs
`genpkey → pubout → dgst -sign … -out V.bin signed-data.bin`
and stops. Nobody splices, nobody verifies (line 31 hands
the verify to "the host" without the command), the final
candidate path (`build/images/t433-resigned-stock.dat`,
manifest `final_candidate.path`) is never named, and the
copy to `D:\FPUPDATE.DAT` is never stated. As written the
owner cannot produce the pinned candidate: `splice` is the
host tooling (`t433_candidate_build.py splice V.bin`,
`len(V)==256` check enforced inside), `verify` reads the
spliced `OUT_FINAL`, and the signed-data blob lives at
`build/images/t433-signed-data.bin` (git-ignored) — the plan's
bare `signed-data.bin`/`V.bin` names and "the owner hands
the host the signed candidate" muddle who runs what.
*Concrete:* replace the block with the manifest's exact
sequence (genpkey+pubout on his machine, host `build`
already done, owner signs the `build/images/t433-signed-data.bin`
blob, returns `V.bin` only — never the private key — host
runs `splice` then `verify`, records the final SHA, copies
to `D:\FPUPDATE.DAT`), and state the host `verify` command
explicitly.

**F2 (should-fix, misreadable outcome) — Candidate identity
is stated ambiguously ("re-signed stock 2.00.06", line 32)
where the design + manifest + gate matrix pin container
version 2.00.07.** §4.1.1 step 1 and §4.6 pin candidate
`2.00.07` vs running `2.00.06` (version-pass = part of
O-SEEN); the manifest's `ffsd_brn.version` is `2.00.07`.
The plan's parenthetical ("version field and V differ")
points the right way, but an owner who reads "2.00.06" as
the *candidate's* version will grade a post-swap version
pass as an anomaly (O-GATEFAIL/O-OLDERVER confusion) or,
worse, expect an equal-version refusal the sitting never
produces. The misread direction here is benign-to-safe
(the go gate + verify still refuse the wrong file), but the
plan's job is to make O-SEEN recognizable. *Concrete:* one
line — "candidate container version 2.00.07 (stock-sourced
content; the APP bytes are stock; `2.00.07 > 2.00.06` is what
passes O-SEEN's version leg)."

**F3 (should-fix, false count) — "14 rows" is wrong; §8 has
16, and the plan's list omits O-BROKENFW + O-AB.** I counted
the design table: O-PRIME, O-RES, O-NR, O-AMB, O-FAULT,
O-NOGO, O-SEEN, O-CANCEL, O-FORBID, O-VIOL, O-REF,
O-OLDERVER, O-GATEFAIL, O-COPYFAIL, O-BROKENFW, O-AB — 16
rows. The plan's list names 14 and drops O-BROKENFW — the
very row line 68 invokes ("Any `BrokenFW!` instead = the
O-BROKENFW row") — and O-AB. O-BROKENFW's precedence rule
(more specific wins over O-REF) and O-AB's pre-write-abort
recovery are both load-bearing rows an owner needs named.
*Concrete:* correct the count and list all 16 (or state "§8,
16 rows, cited" and keep the full name list).

**F4 (should-fix, evidence) — The vehicle-SHA vs session-pin
split (plan-carry (b), AppE (a)) never made it into the plan.**
The plan pins driver + payloads and asserts "build validated
+ READY" but never states that vehicle bytes are pinnable on
the T-422/T-424 gates while *session behavior* is pinned only
on the counter-aware re-proof (`t434-counterproof.py` 17/17 +
`t434-session.py` incl. DOUBLEREAD). A reader who trusts the
driver hash alone over-reads what the validation proved
(harness + ARM emulation, not hardware traffic). *Concrete:*
one sentence in the pins section, verbatim in substance from
Appendix E.

**F5 (note) — "NO-HIT rule" and "PEM/B64 merge rule" are
underspecified jargon.** The PEM/B64 pair-at-`+27` rule
exists (§4.2) but "merge rule" names no behavior, and I
found no "NO-HIT rule" in the design, driver, or build
report. Name the rule (pairs-as-unit + no-context⇒OTHER)
or delete the phrase. **F6 (note) — "host timeout 3600 s"
is unsourced.** §8's standing bound is per-round 30 s;
3600 s appears only in T-424's host-tooling recommendation
(≥1800 s). State whose total it is (lead-set host kill for
~93 rounds) and that it is distinct from the per-round
ceiling. **F7 (note) — "flash is never written by any leg"
(line 133) needs its qualifier.** Literally true of the
plan's legs, but the O-VIOL(b) violation path the plan
itself describes (§"O-VIOL split") *does* write flash via
the camera's engine. Qualify: "no leg of this plan writes
flash; the only flash path is the forbidden O-VIOL engine
firing (do-not-power-off rule)."

### Answers to the review questions

1. **Plan-carry list — (a) E3 carried** (line 14 +
   "the session log states the exact invocation before the
   first round" + line 51 `real_run` path; NOT `--run` ✓).
   **(b) partially carried**: candidate PENDING + two-
   directional fail-closed go gate ✓ (line 16); vehicle/
   session split missing (F4); 451+294 regeneration gate
   omitted (covered live by `real_run`'s SPKI gate rc 6,
   but the plan should name it beside the keypair commands).
   **(c) C2/key-leave carried** (lines 78–85, both as
   before-CANCEL conditions with mismatch = stop; the key-
   leave operationalization "any unexpected UI behavior at
   the cancel = stop" is the right bench translation of the
   `+0x44` bound). **(d) ordered six carried** (TOCTOU,
   S6a, R0 CP15, P2 F1, key-leave, visual — budget-correct
   short shorthands whose full text lives in the design +
   §8; N4's "harness not hardware" sentence is not in the
   plan — fold it into F4's sentence).
2. **Pins — ALL CORRECT,** re-derived from files: P1
   `60abdfb6…` 472 B, P2 `66147bc2…` 472 B, driver
   `24d18623…`, candidate tooling `606f629b…` — everyled
   hash `MATCH`. Candidate PENDING honestly stated (null
   SHA concept carried; "the offline verify is the sitting-
   1 go gate" ✓; re-signed-stock content + even-installed =
   stock reinstall ✓ — subject to F2's naming).
3. **Procedure — FAITHFUL.** Priming/stay-on (lines 41–44),
   OK-only-at-1/NEVER Cancel-Return-at-1/Return-forbidden/
   extra-press-stop (lines 45–48) match §4.1/§4.6 exactly;
   host legs in validated order with E1 gating + named
   refusal map (R0 10 / SCAN 7 / REVERIFY 9 / GONOGO 8 /
   pre-arm 6 / REREAD 9 / DOUBLEREAD 9 / in-gap 5 — I
   re-derived each against `real_run`'s returns, all match);
   R40→R60 phase order ✓; terminus (eStage=2 = O-SEEN with
   `2.00 -> 2.00` appearance honesty, CANCEL, power off,
   NO INSTALL) ✓; O-VIOL split carried with wait-for-Done
   + stock-reinstall honesty ✓.
4. **Outcome table + recovery + standing — cited correctly
   in substance, counted wrong (F3).** Recovery
   (power-cycle-first, key back in every copy, genuine-stock
   route, O-VIOL stock-reinstall) matches §0.1/§7/§8; no
   H13 invented, no H13 needed claimed. Stop rule (any
   refusal/abort/pre-arm/restore-fail = STOP, no patch-
   and-rerun, drivers fail-closed) is the owner's rule ✓.
5. **The ask — UNAMBIGUOUS.** Sitting-1 only, camera
   stock until the go, owner at it day-of, sitting 2
   explicitly not licensed with content pinned at THAT go
   (lines 117–120) ✓; closing line (135) repeats no-install
   + never-written (subject to F7's qualifier).
6. **Anything else the plan lacks:** F1–F4 above; plus the
   plan never names the day-of attestation's second half
   (the `.brn`-guard tooling + C-3 re-guard wiring is in
   the driver but the plan's attestation line covers only
   card state + owner presence). One line — "the driver's
   `.brn` pre-flight + per-round re-guard run as built" —
   closes it. Nothing else; no HOLD-level gap found.

**Checklist (compressed):** premises PASS (pins verified);
state PASS; conclusions PASS (O-SEEN can't be misread
post-F2); controls/windows PASS (refusal map + REREAD/
DOUBLEREAD); misreadable outcomes PASS except F2/F3;
harness PASS (F4 wording); dispatch PASS; tier/rules
PASS; recovery PASS; cost N/A (plan gate).

*Review only. Lead answers F1–F7 in writing; F1–F4 are the
edits blocking SIGNED OFF. No plan rewritten, nothing sent
to the camera, no other agent's files touched.*

---

## Plan re-verification (2026-12-16, F1–F7 + wiring @ `5e3ac8b`)

**Verdict: SIGNED OFF — the plan proceeds to the owner.**

Verified from the diff (`git show 5e3ac8b -- research/plans/
2026-12-16-dryrun-sitting1.md`; 1 file, plan-prose only) and
by re-hashing the pins (all four `MATCH` from files; the
pins table untouched by the edit):

- **F1 CONFIRMED as written.** The prep now names every actor:
  host `build` → owner signs `build/images/t433-signed-data.bin`
  (`dgst -sign … -out V.bin …`) and returns `V.bin` +
  `owner_pub.pem` only (private key never leaves his machine)
  → host `splice` → explicit `python3
  scripts/patches/t433_candidate_build.py verify` (two-
  directional, manifest paths, fail-closed) → final SHA in
  the session log → copy as `D:\FPUPDATE.DAT`. The owner can
  now execute the sitting's preparation without improvising
  a step.
- **F2 CONFIRMED.** "container version 2.00.07 (stock-sourced
  content: the APP bytes are stock; `2.00.07 > 2.00.06` is
  what passes O-SEEN's version leg)" with installable
  content byte-identical to stock 2.00.06 — no remaining
  `2.00.06`-as-candidate reading.
- **F3 CONFIRMED.** "16 rows, cited in full" with O-BROKENFW
  named + precedence rule and O-AB named; my row count
  (16) now matches the plan's.
- **F4 CONFIRMED.** Appendix E (a) stated verbatim in
  substance: vehicle bytes on T-422/T-424 gates; session
  behavior on the counter-aware re-proof (counterproof
  17/17 + session incl. DOUBLEREAD); "harness + ARM
  emulation, not hardware traffic".
- **F5 CONFIRMED.** "Merge rule"/"NO-HIT rule" gone
  (`grep` clean); replaced by the classification rule
  (PEM–B64 pair-at-`+27` = ONE candidate; no-context ⇒
  OTHER) from §4.2. **F6 CONFIRMED:** "host-side session
  kill 3600 s (the lead-set total for the sitting's ~93
  rounds — distinct from the per-round 30 s ceiling)".
  **F7 CONFIRMED:** "no leg of this plan writes flash — the
  only flash path is the forbidden O-VIOL engine firing
  (the do-not-power-off rule)". **Wiring line CONFIRMED:**
  attestation now states the driver's `.brn` pre-flight +
  per-round re-guard run as built.
- **Nothing else drifted.** `git diff 9fd8d53..5e3ac8b
  --name-only` = the plan file only; all pins re-hashed
  MATCH; stale-phrase grep clean. The plan's remainder
  (pins, E3 import pin, procedure, terminus + O-VIOL split,
  bench items, ordered six, ask, sitting-2 exclusion) is
  unchanged from my review and remains faithful.

The plan asks exactly what the owner is approving (sitting 1
only, no install, flash never written by any leg), rests on
the READY build package with E1/E2 closed and pins verified,
and can no longer misread its own outcome on any of F1–F7.
It proceeds to the owner.

*Re-verification only. The lead owns canonical grades and
the Linear record; nothing here was sent to the camera and
no other agent's files were touched.*

---

## Button-card quick check (2026-12-16, GO condition @ `359681b`)

**Verdict: SIGNED OFF — the plan + the card proceed to the
owner.**

Verified from `git show 359681b` (plan-only, 47 insertions)
against the T-435 census (`63511d6`, 54 checks + 7/7
mutants) and the prior sign-offs, with pins re-hashed
(P1/P2/driver/tooling all `MATCH`; the pins table untouched):

1. **Owner's condition + correction EXACT.** Step 0 is now
   his proven sequence: OK at eStage=1 → staging → refusal
   screen → PRESS NOTHING → cable in with the screen
   showing; "the camera never powers off between the priming
   and the cable; no menu-exit step exists or is needed";
   the stage-1 back path (settings-save) is NEVER TOUCHED.
   The dismiss/back-out fiction is deleted from Step 0 and
   the card (step 2: NOTHING — plug in with screen showing).
   Card step 3 + §"owner's verify" step 0 + bench item 1
   implement the detach fallback exactly as the owner set
   it: shooting/playback landing = proceed; anything else
   = STOP, INCONCLUSIVE, nothing written.
2. **The card's 8 steps match the census.** Refusal wording
   "FIRMWARE FILE IS CORRUPTED" / "TURN OFF THE CAMERA" +
   `BrokenFW!` log-only ✓ (census Target 2 draw-call map);
   in-flight/file/2.00-cue ✓ (census Target 3/§cancel);
   cancel drawer "FIRMWARE UPDATE / HAS BEEN CANCELED. /
   TURN OFF THE CAMERA." ✓ (census drawer section); keys
   CLEARED/no-op at the cancel state ✓ (`0x4047E928`);
   inert-keys at refusal ✓; write classes ✓ (card step 5's
   "may save the camera's own settings file — pre-accepted"
   matches the census's `B:\USER_RES` pre-accepted class).
   Forbidden presses unchanged; O-VIOL split cited.
3. **Detach PROVISIONAL-benign honestly carried, not
   upgraded.** The plan says "the code's PROVISIONAL-benign
   verdict" in both §verify step 0 and card step 4, with
   the bench item + anything-else-STOP fallback. The
   census's own split (no-reboot/no-power-off static
   CONFIRMED; landing branches CONFIRMED/on-device
   PROVISIONAL; swapped-key survival PROVISIONAL) is
   covered (conservatively — the plan's blanket
   PROVISIONAL errs toward caution, which is the correct
   direction for a go decision).
4. **Signed-off substance untouched.** Pins re-hashed
   `MATCH`; host legs/order/refusal map, outcome table
   (16 rows + O-BROKENFW precedence + O-AB), O-VIOL split,
   standing conditions: no diff lines touch them.
5. **No internal contradiction.** `grep dismiss/back out`
   over the plan returns only the post-CANCEL "back out →
   power off" (line 105), which is the cancel-drawer exit
   the census maps (keys cleared → power off), not the
   deleted priming dismiss. Residual six + bench items +
   standing conditions are consistent (detach lives as
   bench item 1; the residual six are unchanged and
   additive).

The amendment does what the owner's GO condition required
and nothing more; the plan's settled substance is intact.
It proceeds to the owner.

*Quick check only. The lead owns canonical grades and the
Linear record; nothing here was sent to the camera and no
other agent's files were touched.*
