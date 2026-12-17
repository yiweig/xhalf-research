# Plan-critic: the RAM-test sitting package (C1 patch, Tier-3 go request)

**Plan reviewed:** `research/plans/2026-12-16-ramtest-sitting.md` @ `7a54a26` (Rev 1).
Design: `research/patches/T-455-c1-design.md` @ `d9b91c0` + signoff @ `ff1b4d0`.
Build: `research/patches/T-457-ramtest-build.md` @ `5c6f649` + fix @ `676502d`.
Validation: `research/validation/T-457.md` @ `61931de` + delta-close @ `9420cb6`.
Linear (read-only): XHF-701 (T-455), XHF-703 (T-457), XHF-704 (T-458), XHF-652 (lever-fix arc comments).

**Verdict: EDITS REQUIRED** — the narrow list E1–E5 below. No rebuild, no re-validation needed; all are one-line plan edits (Rev 2). Once applied, the package is READY and the `OWNER-GO-T457-RAMTEST` go request may proceed to the owner.

## Findings, ordered by severity

### E1 (blocking — stale premise): the status line says the delta-close is still in flight; it has landed
- **Evidence:** plan line 3: "the build (T-457 @ `5c6f649` + the one-argument fix @ `676502d`) validated with the delta-close in flight; the plan-critic's review pending." The plan was committed @ `7a54a26` (18:40:55) one minute **before** the delta-close @ `9420cb6` (18:41:46). The delta-close (T-458 §7, XHF-704 comment `f5c01dfa`) closes V3: suite 27/27 with the inverted probe, build VALIDATED on the final bytes (`eb9c7242`). The Linear record has since advanced past the plan's status line — an owner reading the plan alone would see a pending gate that is in fact closed.
- **Suggested change:** Rev-2 status line: "the build VALIDATED on the final bytes @ `9420cb6` (all five checks PASS; suite 27/27); the plan-critic review in this file; NOTHING runs without the owner's explicit go…". Nothing else in the plan depends on the old wording.

### E2 (blocking — go exactness): the blob pin is truncated and the wrapper's tool pin is missing
- **Evidence:** pins table, blob row: `981bc750…` (8 hex chars). The exact blob hash on the final bytes is `981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591` (driver `PATCH_SHA`, validation §2/V2). Every other artifact is pinned full-length. Separately, the wrapper's enforced pin set (`t457_live_wrapper.py` lines 31–36) includes `tools/h12/sidc-payload.py` (`5cc2c9b5…`) — the write vehicle — and the plan's table omits it entirely, so the go as written does not cover one of the files the wrapper fails closed on. (The payload `ac48c1ef…`, driver `eb9c7242…`, wrapper `94171d92…`, gates `7d88707d…` and `owner_pub.pem` `14a06c83…` pins I re-hashed from the working tree and they all MATCH the validation's final bytes — see checklist item 1.)
- **Suggested change:** expand the blob row to the full hash; add a tool row: `tools/h12/sidc-payload.py` → `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` (citing the wrapper's pin table as the enforcement, per the go-pinning rule). The stale go-string comment (`7c2d0be1…`) stays on the opportunistic list as flagged — inert, since the wrapper's table enforces the real files.

### E3 (blocking — the protocol is not yet binding on the owner): the sim pair is an "e.g." and the live-config mismatch is not signposted
- **Evidence:** design §2.4 requires: two photos with different sims **both confirmed in-scope pre-go** (MakerNote families in `{0x8000, 0x310, 0x500, 0x501, 0x502, 0x503}`, T-455 §1.2 / T-379 §2.3), **including a live-config-mismatch photo** (live selector ≠ photo sim) — this is what separates the second's-sim reading from live-config coincidence (a stale parse vs the live config staying open is exactly why the single-photo check is INCONCLUSIVE by construction, §2.4). Plan step 2 says only "e.g., Classic Neg, then Sepia (both in the supported families; the live config set to a third value per the design's protocol)". The "e.g." is non-binding (the owner could pick an advanced sim outside the gate set), and "set to a third value" does not state (a) the sequence that produces A/B MakerNotes while the live selector ends on C, or (b) the requirement that the live selector differ from **both** photos' sims and why. Classic Neg (0x8000 family) and Sepia (0x500 family) are in fact both in the gate set (T-379 mapping: `0x500→AR_S`), but the plan never says so.
- **Suggested change:** bind the sequence in one sentence, e.g.: "set sim A (Classic Neg, family 0x8000), shoot; set sim B (Sepia, family 0x500), shoot; set the live selector to C, different from both A and B; then lever-review the SECOND photo" — plus the clause "the live selector must differ from both photos' sims, so the second's-sim reading cannot be live-config coincidence (design §2.4)". Confirm A and B are in the gate set pre-go, and name which.

### E4 (blocking — a readout row misattributes its cause): "band-only" is not the mode-byte fallback
- **Evidence:** plan readouts, band-only row: "(the mode byte not 5, or the PB index out of range)". Per design §1.2 (gate) and §5 (behaviour): a mode-byte mismatch (`0x886 != 5`) takes the **stock tail** — it draws the normal Provia icon, it is not band-only. Band-only is the converter-faithful `PB index 0xD..0x28` leaf (`§4`), and index `>0x28` is no-draw. The plan inherits the coarse gloss in §2.4 ("PB index out of range, or the mode gate fell back") but the §1.2/§5 mapping is the precise one the log will grade against — and the plan promises "the specific row named in the log". Since the protocol shoots only canonical in-scope sims, band-only should not occur at all; if it does, the log must not record "mode byte".
- **Suggested change:** split the rows: (a) "band-only → PB index 0xD..0x28 (advanced — not expected for A/B; if seen, log as an out-of-scope sim)" ; (b) fold the mode-byte case into the still-PRVIA row: "still PROVIA = gate did not fire its context (including mode `0x886 != 5` → stock fallback) — inconclusive, trigger-state re-examined offline (design §4)". Carry design §2.4's coarse gloss verbatim nowhere; the sitting log follows §1.2/§5.

### E5 (blocking — misread risk): the shared-screen scope deferral is stated only inside the works row, not in the NOT-licensed list
- **Evidence:** design §2: C1 reroutes **every** screen-`0x2050` FSIM draw that passes the PB gate (post-capture previews and transition draws included); the owner's lever-only vs whole-`0x2050` decision is deferred to the **sitting-2 Tier-3 go**. The plan never asks the owner to decide scope here — good — but the ONLY place that deferral appears is inside the works readout ("…the Tier-3 install go with the shared-screen scope as the owner's explicit accept/reject"). The NOT-licensed list (image build, signing, flash-readiness, sitting-2 install) does not name the scope decision. An owner who reads only the NOT-licensed list or who, in the moment, sees the post-capture draw reroute (expected fresh per design §2 — `pb` then holds the just-parsed photo) has no pre-declared reading for it and could read tonight's success as scope acceptance.
- **Suggested change:** add to the NOT-licensed list: "the whole-`0x2050` vs lever-only scope decision (deferred to the sitting-2 go; tonight's post-capture draws rerouting is the stated intended-fresh behaviour, design §2, not a failure and not scope acceptance)". One line; it closes the only remaining misread path I found (see checklist item 5).

## Checklist results

1. **Premises against the record — FINDING (E1, E2) / otherwise PASS.** I re-hashed the working tree: payload `ac48c1ef…` (472 B), driver `eb9c7242…`, wrapper `94171d92…`, gates `7d88707d…`, `owner_pub.pem` `14a06c83…` — all match the validation's final bytes; the blob `981bc750…` was re-derived word-for-word in V2. Owner observations carried (T-451: photo `0x8000/0x0800`→CNEG, PROVIA datum) are intact in the design inputs. No CONFIRMED premise is superseded. The sole stale premise is the status line (E1).
2. **State the experiment runs in — PASS.** The draw exists only unplugged on battery (per-view UI absent in USB mode, T-367 R1; the T-451 baseline confirmed the view slot NULL in USB). Plan step 2 correctly unplugs the camera; the planted site/cave only fires on the `0x2050` draw the owner provokes. The trigger can fire at the moment needed.
3. **Conclusions vs evidence — FINDING (E3, E4).** The works readout claims "the freshness proven" — true only under the third-value live-config premise, which E3 makes binding. The band-only row names the wrong cause (E4). Alternative explanations for the still-PRVIA row (mode-byte vs wrong path vs inert patch) are correctly left INCONCLUSIVE and not overclaimed; the falsification row (first's sim = stale) is exact.
4. **Controls and observation windows — PASS.** The two-photo protocol IS the control (first vs second + third live config + arm/non-arm contrast); the observation window (an immediate lever draw) is ample; the "clean" reading (no ghosting on the patched draw) is watched on the only screen that can show it.
5. **Misreadable outcomes — FINDING (E4, E5).** Band-only misattribution (E4); intermediate post-capture reroutes have no pre-declared reading (E5 — an owner's surprise there could be misread as a fault or as scope acceptance). The falsification row is correctly carried with its consequence (nothing proceeds).
6. **Harness and emulator assumptions — PASS.** The validator checked the work, not the plan; the plan quotes only the VALIDATED bytes (post delta-close). The V3 episode (gates 50/50 green while `real_run` was unrunnable) is exactly the harness gap that was caught and closed by the inverted probe (27/27) — and the plan now pins the final bytes, not the intermediate ones.
7. **Hidden callers and runtime dispatch — N/A.** No "cold"/"unreachable"/"0 callers" claim is made by the plan; the cave-safety argument was validated by the design (§5) and the payload decode (V1), not by the function index alone.
8. **Tier and rules — PASS.** Tier-3 framing is honest: a NEW payload class (patch-write) on a proven vehicle (S6a), stated plainly in the status line rather than glossed as "the proven class". Standing rules all present: `.brn` guard, day-of attestation, 3600 s kill, NEW log with pins, wedge protocol, RAM-only, go-pinning, fail-closed after, quit Image Capture/Photos + stop `icdd`. Nothing is armed during the owner's steps ("unplugged on battery (nothing armed)" — the RAM bytes persist but no vehicle is armable).
9. **Failure modes and recovery — PASS.** Recovery is the power cycle → stock RAM byte-for-byte (site word `0xEAFFE716`, zero cave), correctly scoped as RAM-only; the design's §6 table (flashed-patch failures are NOT power-cycle recoverable) is quoted for the future image, not conflated with tonight. A wedge stops the session with round+phase recorded, no re-run that night.
10. **Cost — PASS.** The combined RAM-test + observation sitting is the cheapest valid way to close R1 (patched draw only) and R2 (by construction) in one sitting; no cheaper offline or hand check exists.

## Items not checked (and why)
- **The .brn guard implementation internals and the read-vehicle's never-wedged record** — quoted from the build/validation; the plan is not the place to re-audit them, and the guard is restated correctly as statute.
- **Sepia's physical MakerNote bytes for a given unit** — the family-code binding in E3 is the design's claim (T-379); whether the owner's specific files carry `0x500` is confirmed on the day, not in this review.
- **Linear status updates / grades** — read-only per the mandate; the lead owns canonical grades. No Linear writes were made or needed.

## The single best improvement (even if a future plan were READY)
On the works readout, change "the chain proceeds to step (iii)" to "the lead re-tasks step (iii) as its own gated task" — tonight's success authorises a *proposal*, not a build. This removes the last sentence a tired owner could read as a licence, at the cost of one clause.

---
*Plan-critic review, 2026-12-16. No live work; the camera is off and stock; the lead applies the edits and posts the verdict's effect on the Linear issues.*

---

## Conversion check (Rev 2 @ `057d34b`) — 2026-12-16

**Verdict: READY — the `OWNER-GO-T457-RAMTEST` request proceeds to the owner.**

I verified the `057d34b` diff (plan-only, 1 file, 8+/7−; no pin or artifact touched — re-hashed all seven pins from the working tree) against E1–E5 **word-for-word**, not the commit message:

| Edit | Diff evidence | Closes? |
|---|---|---|
| **E1** | Status line now "Rev 2 … VALIDATED on the final bytes (the delta-close landed @ `9420cb6`, 27/27)" | Yes — no stale "in flight" premise remains. |
| **E2** | Blob row now the full `981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591` (identical to the driver's `PATCH_SHA` literal); new row pins the wrapper-enforced sidc tool `5cc2c9b5…` (`tools/h12/sidc-payload.py` — re-hashed, matches) | Yes — pin table complete (7/7). |
| **E3** | Step 2 now the bound sequence: "photo A: a `0x8000`-family sim (e.g., Classic Neg); photo B: a `0x500`-family sim (e.g., Sepia); the live config set to a value C ≠ both — … a third-value live config means a reading matching C cannot be the patched draw's fresh parse" | Yes — families named (in the §1.2 gate set), live-config coincidence explicitly excluded. The "e.g." now illustrates binding families, not non-binding suggestions. |
| **E4** | Step 4: "band-only (the band drawn, no icon) = the PB index out of range (`0xD..0x28`)" vs "the stock PROVIA icon shown = the mode byte not 5 (the gate's stock fallback…) or the gate not firing — the inconclusive reading"; readouts table split identically | Yes — matches design §1.2/§5. Minor seam: the readout's band-only line now appends "A stock PROVIA icon … merged below" pointing at the still-PRVIA row — redundant in phrasing but unambiguous in consequence (inconclusive, nothing proceeds). Not a blocker. |
| **E5** | NOT-licensed now carries: "The shared-screen scope decision is DEFERRED: the post-capture reroutes … are intended-fresh behavior, NOT scope acceptance — the whole-`0x2050` vs lever-only scope stays the owner's explicit accept/reject at the sitting-2 Tier-3 go" | Yes — the deferral is stated where the owner reads it, not only inside the works row. |
| **Best improvement** | Works readout now "the lead re-tasks step (iii) as its own gated task: the image build" (and echoed in NOT-licensed) | Yes — applied in both places. |

Pins untouched by the diff: payload `ac48c1ef…`, blob `981bc750e8b2…da1591`, driver `eb9c7242…`, wrapper `94171d92…`, gates `7d88707d…`, `owner_pub.pem` `14a06c83…`, sidc tool `5cc2c9b5…` — the plan's Rev-2 pins are the validation's final bytes. No new finding; nothing re-checked differently from the checklist above. **READY.**
