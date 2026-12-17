# Plan-critic critique — the H12 resolver package + Tier-2 go request (2026-12-16)

**Target:** `research/plans/2026-12-16-h12-resolver-sitting.md` @ `7e8c0c0` — the lever-identity round, Tier 2, the proven read class, go string `OWNER-GO-T451-H12RESOLVE`. The complete chain: pinned target spec (T-450 @ `488e983`), build + grade-rows fix (T-451 @ `c49fa7a` post-fix), validation + delta-close (T-452 @ `8d63c14` + `@3ab8e9e`), this plan + go request (@ `7e8c0c0`).
**Inputs read:** the plan; T-450 (`research/disassembly/T-450-h12-read-targets.md`); T-451 build report (`research/patches/T-451-h12-round-build.md`, incl. post-fix §8); T-452 validation (`research/validation/T-451.md` §§1–8 incl. delta-close §8); driver/wrapper/manifest sources; Linear XHF-696/697/698 (read-only) + XHF-652 route comments (ladder, T-446 blind-instrument retirement, T-447/T-448 closures). Linear read-only; no live work; nothing else written.
**Working tree re-hashed** independently for every pinned artifact (see §1). Suites re-run by the critic on the final bytes: gates 63/63, driver self-test 40/40 + simulate 18/18, validator suite 59/59.

**Verdict: EDITS REQUIRED — the go request does not proceed to the owner until E1 (and preferably E2) are fixed in the plan.** The pins are exact, the readouts are correctly leg-qualified, the safety envelope is honest, and the NOT-licensed list is complete in substance. But as ordered, the sitting's **step one pollutes its own baseline** and cannot produce the fresh L2 it promises (E1); and the plan **omits the stale/L-2 PROVISIONAL readout** the driver can actually return (E2). Both are plan-prose fixes — no artifact re-pin, no re-validation needed — so the package is one narrow edit away from READY. The lead applies the edits; the critic does not rewrite the package.

---

## 1. The pins — complete, exact, matching the validation's final bytes and the working tree

| Artifact | Plan pin | Working tree (re-hashed by critic) | Match |
|---|---|---|---|
| Read payload `build/payloads/t367_read_code.bin` (344 B, UNCHANGED) | `f0f7174b…` full | `f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849` | MATCH |
| Session driver `scripts/patches/t451_session_driver.py` | `bbb423c1…` full | `bbb423c1bd2b9048317c85273dbc63c6a938abe33331b3769bc46db7cd15252b` | MATCH |
| Gates suite `scripts/patches/t451_gates.py` | `1faf833a…` full | `1faf833a898b618de020e3d71682042caf03b050136c6f213ee966697d96e6f6` | MATCH |
| Live wrapper `scripts/patches/t451_live_wrapper.py` | `1cd01264…` full | `1cd01264e7ed5d8f6afc73fa449ec6d2361f9c4999a62ce2507587e5b911ccc8` | MATCH |
| `owner_pub.pem` | `14a06c83…` full | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` | MATCH |
| Manifest `scripts/patches/t451_manifest.json` | (not pinned in the plan table; carries the same values) | `17eff4b9ac75ede9ad895bd9cf7e3a6166e160aef41d131bb89caafcbf87c307`; its `driver`/`wrapper`/`gates`/`payload`/`owner_pub_pem` entries equal the plan pins above | CONSISTENT |
| Go string | `OWNER-GO-T451-H12RESOLVE` | driver `GO_REQUIRED`, manifest `go_string` — identical | MATCH |
| `SESSION_APPROVED` | stated fail-closed | `= False` in committed source, reset in `finally` | MATCH |

The wrapper's `pins` dict enforces the payload, payload manifest, driver, tool (`5cc2c9b5…`) and `owner_pub.pem` fail-closed before the link opens (source order checked: pin loop → sitting gate → link); the wrapper's own hash is pinned by plan + manifest, which is the established T-443 convention. The tool hash rides code-pinned via the wrapper/driver `TOOL_SHA`, exactly as in prior sittings. The two-invocation structure is stated correctly: **baseline first, then the owner's unplugged press, then post; the post REFUSES pre-traffic without the baseline snapshot** (driver `main()` `load_baseline` check before writer/link creation, rc 2, nothing sent — re-run green). The pins section also correctly states the go-pinning rule (any camera-side change voids the go). **Pins: PASS.**

---

## 2. E1 [BLOCKING] — step one (free observation) pollutes the baseline; fresh is unreachable as ordered

**Evidence.**

- Plan step 1: the owner shoots a photo and **presses the lever to view it** (unplugged), then step 2 takes the **baseline** tethered capture, then step 3 is a **second** unplugged lever press, then post.
- The step-1 press goes through the same unknown arm as the step-3 press — that is the point of the free observation (T-344 route (ii)) — so it writes the very P24 markers the baseline must capture *before* the measured press: `+0x9D` (`strb` @`0x4041C98C` in the L2 arm) or `+0x9B=1`/`+0x9A=0` (`SnapOneHold_Create` @`0x404A0594`/`0x404A0590`; T-450 §1 T5). The P24 object is a single BSS object; the attach path does not wipe RAM (T-450 §2: "the P24 object RAM contents … are not wiped by a reboot"/attach). Nothing in the plan power-cycles or clears between steps 1 and 2.
- The spec's own baseline definition is violated by the order: T-450 §5 — "If the plan can afford a **baseline tethered read before the owner unplugs/presses the lever**, the same target set read twice makes L-1/S-1 attribution stronger; if not, pre-declare them PROVISIONAL." The plan puts a press *before* the baseline.
- Consequence: baseline `+0x9D`/`+0x9B` are already post-press values, so the fresh test (`baseline == 0`, the only path to bare `L2` in `grade()`) cannot be met on a second press of the same state. The driver will return `L2`-compatible **PROVISIONAL** (L-1 stale / L-2), not the fresh `L2` the plan's readout promises ("L2 (fresh, with the baseline delta corroborated)"). The free-observation datum is still folded in, but the instrument's discriminating power is degraded by the choreography, not by the hardware.

**Suggested change (narrow, no artifact change).** Split step 1: the owner **shoots** the non-Provia photo before the baseline (shooting does not invoke the review arm), the **baseline** runs before any lever press, and the **single measured press (step 3) doubles as the free observation** — the owner reads the small screen on that press before replugging, and that reading is the datum. Alternatively, keep two presses only if the plan adds an explicit power-cycle between step 1 and baseline with the BSS-zero consequence stated. Either makes the baseline a true pre-lever capture; the current order must not fly.

---

## 3. E2 [BLOCKING] — the stale / L-2 readout is missing; the plan promises only fresh L2

**Evidence.**

- `grade()` returns `L2` in three cases (driver lines 299–304): L-1 fresh → `L2` (bare), L-1 stale (`baseline +0x9D != 0`) → `L2` with PROVISIONAL printed, L-2 (no PB parse) → `L2` with PROVISIONAL printed. T-450 §3.1 grades stale / L-2 as **PROVISIONAL, not CONFIRMED**, explicitly ("do not upgrade to CONFIRMED").
- The plan's step 5 names only "**L2** (fresh, with the baseline delta corroborated)" and the readout bullet only "**L2 (fresh):** T-379's build gate closes". A stale/L-2 `L2` verdict string arriving in the log would therefore be undecodable against the plan — and misreadable as gate-closing when the spec says it does not.
- Related ambiguity (same fix, one sentence each): (a) step 4's "INCONCLUSIVE recorded" on gate-0 NULL reads as a final verdict, but the driver records gate-0 INCONCLUSIVE **for the node row only** and may still verdict `L2`/`SNAP2` on the P24/PB rows with its printed NOTE (gate-0 + P24/PB rows proceed). The plan should say so, because gate-0 NULL is the *expected* outcome on the record (T-367 live NULL; the record leans against survival). (b) Step 2's parenthetical lists only R1/R2 for the baseline; the baseline runs the **same gated set R1–R5** (R3 expected skip in tethered USB state; T-451 §1.1, validator V2(a) PASS) — otherwise the owner expects a lighter capture than the driver runs.

**Suggested change.** Add the stale/L-2 row verbatim in substance: *stale / L-2 `L2`-compatible (PROVISIONAL) does NOT close the T-379 build gate; named follow-up per spec (baseline / PB-field inspection; re-scoped round decision by the lead).* Add one line each: gate-0 NULL forces the *node row* INCONCLUSIVE, the P24/PB verdict may still discriminate (NOTE printed); the baseline runs R1–R5 gated. No driver change.

---

## 4. What is right (each stated against the record)

**The question and its standing (PASS).** L2 vs SNAP2 is the one gate on the validated T-379 call-site fix; the offline route is exhausted (T-385 + T-447 @ `460e3e5`, decompress-and-hunt closed negative), the first live instrument was retired pre-go for a blind readout (T-446 V5 @ `b844919`: `[P+0x6C]` is a 0/1 validity flag; every capture INCONCLUSIVE), and the drawer-side alternative is closed and validated negative (T-448 @ `503cacf` + T-449 validation closure @ `86078dc`). XHF-652's route state (ladder FREE → H12 resolver → T-379 build path) matches the plan's framing. Nothing here has been answered already; no owner test has closed it. The free-observation readout is correctly framed as **narrowing patch semantics (live-config vs defaults), not resolving identity** — matching XHF-652's ladder step (1) and T-344 route (ii). The plan states it as free and the owner's (zero tooling, nothing armed, nothing sent). **PASS** — subject to E1's re-sequencing.

**The discriminating markers and the persistence answer (PASS).** P24 `+0x9D` (L2 open-result store, instruction named) vs `+0x9B`/`+0x9A` (SnapOneHold creator) with the PB parse state as support is exactly the spec's §1 T4/T5 + §3.5 ("the decisive support … comes from the P24 markers, subject to the baseline/staleness falsifier"). The persistence answer is honest: NOT established, first-gate risk, the record leans against the view descriptor surviving the attach — hence gate 0. The pre-declared readout table (§3, incl. O-2 conflict and S-1 PROVISIONAL-on-message-identity, both fixed and delta-closed: O-2 probe green, suite 59/59, "VALIDATED as built") is carried faithfully in the plan's step 5 and readouts. The refusal set (14-case; gate-0 skip/continue; `post` pre-traffic refusal) is the T-450 §4 set, PASS per validator V4/V5.

**The readouts — correctly scoped and leg-qualified (PASS, modulo E2).** *L2 fresh* → T-379 build gate closes, and the plan hands off through the correct gated chain (patch build → mod image → owner's one signing command → flash-readiness review on the exact hash → merged sitting-2 plan → plan-critic → owner's **Tier-3** go). That chain correctly preserves the T-379 design's two gates (identity closes the *build* gate; the update-menu trace closes the *flash* gate) — the plan does not license itself as the flash go. *SNAP2* carries its qualifier everywhere it appears in the plan ("PROVISIONAL on message identity — the markers support the SnapOneHold state, not a message-word capture"), matching spec falsifier (iii) and the driver's printed qualifier; it is not overstated as a direct `0xF0000001` capture. *INCONCLUSIVE* carries the spec's named offline follow-ups by reference. The **wedge row is present** ("the exact round and phase recorded, no re-run that night") even though the read class has never wedged — correct, the rule is the rule. No row reads stronger than its evidence **once E2's stale qualifier is added**.

**The safety envelope (PASS).** Read-only scope is stated honestly ("no writes to any camera state beyond the proven hook-slot arm/restore cycle of the read class"), and the build backs it: payload UNCHANGED `f0f7174b…`, `lr`-clean validated twice (T-446 V1; T-452 V4 — zero `lr` operands, sentinel at every exit, clobber mutant caught; critic re-confirmed the suite green on the final bytes); D-1 arm-failure restore fix closed and validator-confirmed as the only behaviour change. Gate 0's skip is honest (node round SKIPPED, provenance recorded, R4/R5 proceed; R4/R5 refusals fatal-INCONCLUSIVE, restore+verify, nothing further sent). The baseline's refusal semantics are pre-traffic (rc 2 before any link traffic). The `.brn` guard (pre-flight + per-round re-guard at session open and after reconnects), the day-of attestation (no `.brn`/`firmware*` of any name), the owner at the camera, the 3600 s host kill, the NEW log (pins before the first round), the exact-hash go-pinning, and fail-closed afterward (`SESSION_APPROVED=False` verified in source) are all present. Tier is correct: **Tier 2** (already-proven read class, one go covering both invocations, nothing left armed).

**The NOT-licensed list (PASS in substance).** "Any build of the T-379 patch; any mod image work; sitting 2 (the install)" — each its own gate, with the one-question/one-instrument scope stated. The plan correctly refuses to license a build or image on any outcome of this sitting. Two one-line strengthenings are worth taking with E1/E2 (not independently blocking): add *"no Finding promotion beyond the sitting's scoped verdict"* to the list, and *"quit Image Capture/Photos, stop `icdd`"* to the statutes, so the plan carries the standing AGENTS.md rules on its face.

---

## 5. Could the owner misread it?

- **SNAP2 as a definitive identity answer.** Guarded: the qualifier appears in step 5 *and* the SNAP2 readout bullet, and the driver prints it per run. The owner would have to skip both texts to over-read. **Guarded.**
- **A stale / L-2 `L2` as gate-closing.** **NOT guarded as written** — this is E2. After E2, the stale row names its own reading (PROVISIONAL, no gate) and the trap closes.
- **INCONCLUSIVE as instrument failure.** Guarded: the bullet says "the record states exactly what was captured and why it did not discriminate," and the wedge is a separate row with its own protocol. **Guarded.**
- **"Fresh L2 expected" when the order makes it impossible.** **NOT guarded as written** — this is E1. After re-sequencing, the fresh case is reachable and the expectation is honest.
- **"A live sitting means writes."** Guarded: the read-only scope is bolded in the statutes; the only camera-state touch named is the hook arm/restore cycle. **Guarded.**
- **Gate-0 NULL as "the sitting failed."** Partially unguarded as written — see E2(a). Gate-0 NULL is the expected path and the P24/PB half may still answer; one sentence closes it.

---

## Checklist

1. **Premises against the record — PASS (modulo E1).** Every cited fact (T-385/T-447 offline-closed, T-446 instrument retired, T-448/T-449 drawer-negative, payload unchanged, O-rows/S-1 qualifier carried) is still true; nothing is already answered; nothing cited CONFIRMED is merely PROVISIONAL. The ordering in E1 contradicts the spec's own §5 baseline precondition.
2. **The state the experiment runs in — PASS.** Lever review cannot happen while USB is connected; the plan correctly interleaves two battery/unplugged presses between two tethered captures, and gate 0 bounds the one state (view descriptor) that does not exist in USB mode. P24/PB RAM persistence across the attach is the designed hope, honest about its limit.
3. **Conclusions vs evidence — PASS (modulo E2).** L2 fresh / SNAP2 (PROVISIONAL) / INCONCLUSIVE rows each name the alternative (stale markers; unstaged writer census over the P24-literal class; both-arms-ran) and the design separates them by the baseline delta + PB evidence. The stale alternative is exactly what E2 adds to the plan text.
4. **Controls and observation windows — FINDING (E1).** The baseline *is* the staleness control, but as ordered it is captured after a press, so it cannot control for staleness. Re-sequencing restores it. (No 1–7-minute wedge windows apply; reads are synchronous snapshots.)
5. **Misreadable outcomes — PASS (modulo E1/E2).** Stale value, gate-0 skip, conflict rows, stale/L-2, and the wedge each have pre-declared readings except where E2 names the gap; no buffer/timer/host-bug path masquerades as success (acceptance triple per round, fail-closed rc mapping).
6. **Harness and emulator assumptions — PASS.** No gate passes on assumed values: refusal set, sentinel, grading rows, and pin consistency are all probed from the final bytes (63/63, 40/40+18/18, 59/59 re-run green by the critic/validator). The emulator is not leaned on for a live claim.
7. **Hidden callers and runtime dispatch — PASS (with the spec's scoping).** The `+0x9D`/`+0x9B`/`+0x9A` writer census is honestly scoped (P24-literal class) and the plan follows the spec in treating SNAP2 as PROVISIONAL-on-identity rather than a capture; the C-5 unknown-callback default is INCONCLUSIVE with a named offline closure. No cold/unreachable claim is made.
8. **Tier and rules — PASS.** Correctly framed Tier 2 for the proven read class; go-pinning, `.brn` guard, COLDDATA exclusion (driver `WRITE_SPANS` + threshold check), no vendor ops `0x1021–0x1026`, nothing armed during normal use — all respected. (One-line additions suggested in §4 do not affect the tier.)
9. **Failure modes and recovery — PASS.** RAM-only reads; every round restores and verifies; a mistake cannot stop the APP before USB/PTP and writes nothing to flash; power-cycle/battery-pull recover any wedge (standing protocol; the class has never wedged). Nothing unrecoverable is introduced; H13 correctly not called on.
10. **Cost — PASS.** Offline is exhausted; the free observation is the cheapest possible prior, and the proven read class is the cheapest reliable instrument. No cheaper way to the same answer is overlooked.

---

## Not checked

- Payload/driver/wrapper bytes were not re-decoded by the critic beyond re-hashing and re-running the builder + validator suites on the final bytes (the right level for a plan review; the validator's V1–V5 + delta-close §8 is the byte-level check and stands).
- The T-450 spec was read in full and spot-verified against the cited instruction words, not re-derived from the slice; the critic relies on its 125/125 `--check` plus the T-452 probes.
- Live behaviour (whether gate 0 NULLs, whether markers persist across the replug) is untested by definition until the sitting runs; E1/E2 ensure the plan is honest about both branches when it does.

## Edits required (narrow list — the lead applies)

1. **Re-sequence step 1 / baseline / measured press (E1):** shoot before the baseline; single measured press doubling as the free observation (or explicit power-cycle + re-baseline). Until then, do not promise fresh.
2. **Add the stale/L-2 readout (E2):** `L2`-compatible (PROVISIONAL) does not close the build gate; named follow-up. Plus the two one-line clarifications: gate-0 NULL forces the *node row* INCONCLUSIVE (P24/PB may still discriminate, NOTE printed), and the baseline runs the same gated R1–R5 (R3 expected skip).
3. **(With 1–2)** refresh the Status line (delta-close has landed: VALIDATED as built, 59/59) and add the two one-line strengthenings (no promotion beyond the scoped verdict; quit Image Capture/Photos + stop `icdd`).

No re-pin, no new validation, no re-critique of artifacts is required after these plan-only edits — the go request then proceeds to the owner.

## Single best improvement (even if READY)

**Merge the free observation into the measured press (E1): one photo shot before the baseline, one press that is both the measured lever press and the owner's free datum.** It costs nothing, it is the fastest honest choreography the record allows, and it converts the instrument's promised resolution (fresh vs stale) from impossible-as-ordered to reachable. Everything else in this package is already at the standard the owner should expect on a go.

---

*Plan-critic, fresh context, read-only outside this file; no Linear writes; no live work. The lead answers each point in writing per the plan-critic gate.*

---

## Conversion check — plan Rev 2 @ `63f9b3f` (2026-12-16)

**Scope:** plan-only diff (`research/plans/2026-12-16-h12-resolver-sitting.md`, 1 file, 9+/8−); the pins untouched; no re-validation required per the original verdict. Verified against `git show 63f9b3f` + the Rev 2 working-tree plan.

| Edit | Verified in Rev 2 | Result |
|---|---|---|
| **E1 — baseline unpolluted** | Step 1 is now preparation with **NO lever press** ("Do not press the lever in this step — a pre-baseline press would pollute the P24 markers the baseline must capture pre-press"); step 3 is **"THE SINGLE MEASURED PRESS — which IS the free observation's press"** (unplugged, nothing armed, owner reads the small screen on the same press that writes the markers: "One press, both purposes"); step 2 states the baseline **"running the same gated R1–R5 target set as the post, so every target has a pre-press value."** Fresh is reachable; the shooting-before-baseline ordering is sound (any shooting effect is baseline-captured, the measured delta is the press's). | **CLOSED** |
| **E2 — stale row + gate-0 scope** | New readout row: **"L2-COMPATIBLE (STALE — PROVISIONAL; does NOT close the build gate)"** with the named follow-up (power cycle + fresh re-baseline + re-press sitting; "the RAM markers do not survive the cycle"). Fresh row now reads "(FRESH — the baseline delta corroborating the markers)". Step 4 and the INCONCLUSIVE row both state: **"the gate-0 NULL forces the NODE row INCONCLUSIVE only; the P24/PB rows may still discriminate."** This matches `grade()` exactly (fresh bare `L2`; stale/L-2 `L2` + PROVISIONAL). | **CLOSED** |
| **E3 — refresh + one-liners** | Status: Rev 2, delta-close @ `3ab8e9e` — VALIDATED as built, 59/59 on the final bytes. Statutes now carry **"NO PROMOTION beyond the sitting's scoped verdict"** and **"quit Image Capture and Photos, and stop `icdd`, during the session."** | **CLOSED** |
| **Pins untouched** | Plan pins re-extracted from the Rev 2 file: payload `f0f7174b…` / driver `bbb423c1…` / gates `1faf833a…` / wrapper `1cd01264…` / `owner_pub.pem 14a06c83…` — all five byte-identical to the working tree (re-hashed). The diff touches the plan only; the go string and `SESSION_APPROVED=False` stance are unchanged. | **PASS** |

No new product of the conversion is introduced: no pin, driver, or readout semantics changed; the NOT-licensed list stands; the free datum remains narrowing (not identity-resolving). The residual wording notes from the original critique (step-5 shorthand, the follow-up sitting's own future go) are non-blocking: the readouts section is now the authoritative, complete statement, and any re-run returns as its own go.

**Final verdict: READY — the `OWNER-GO-T451-H12RESOLVE` request proceeds to the owner.** The plan as of Rev 2 `@63f9b3f` is the exact artefact the go pins; the E1–E3 conversion is faithful and complete. No live work until the owner's go (plus the day-of attestation, with him at the camera).

*Conversion check: plan-only; read-only outside this file; no Linear writes; no live work.*
