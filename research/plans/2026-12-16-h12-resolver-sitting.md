# The H12 resolver sitting (the lever-identity round) — the session plan + the Tier-2 go request (2026-12-16)

**Status:** Rev 2 — the T-451 round built + validated END TO END (the O-rows fix @ `c49fa7a`; the validator's delta-close @ `3ab8e9e` — VALIDATED as built, 59/59 on the final bytes); the plan-critic's E1–E3 applied; the conversion check pending. **This plan is the Tier-2 proposal (the already-proven read class): NOTHING runs without the owner's explicit go for this exact plan and its pins. The camera stays off and stock until that go, with the owner at it.**

## The question this sitting answers — and why it gates the sitting-2 mod

The lever/PROVIA bug fix (T-379, validated) is conditional on which UI arm the lever's review uses (L2 vs SNAP2) — **unobtainable offline** (T-385 + T-447 exhausted every held byte plain and compressed; the first live instrument retired pre-go for a blind readout; the drawer-side alternative closed and validated negative). This sitting answers it with the proven read class: **the P24 state markers** (`+0x9D` the L2 arm's open-result store, written by an instruction the record can name; `+0x9B`/`+0x9A` the SnapOneHold creator's markers), captured **baseline-then-post** around the owner's unplugged lever press, with **gate 0** guarding the one target that may not survive the USB attach.

## The pins (the go's coverage; any camera-side change voids the go; verified from the working tree by the lead)

| Artifact | Pin |
|---|---|
| **The read payload (UNCHANGED — the class that never wedged in any sitting)** | `f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849` (344 B, `build/payloads/t367_read_code.bin`) — `lr`-clean validated twice (T-446 V1; T-452 V4: zero `lr` operands, the sentinel at every exit, the clobber mutant caught) |
| **The session driver** | `bbb423c1bd2b9048317c85273dbc63c6a938abe33331b3769bc46db7cd15252b` (`scripts/patches/t451_session_driver.py`; the go string `OWNER-GO-T451-H12RESOLVE`; the round: R1/R2 statics -> gate 0 -> R3 the gated node block -> R4 the PB block -> R5 the P24 block; the baseline-then-post sittings with the post REFUSING pre-traffic without the baseline snapshot; **the O-conflict rows and the S-1 PROVISIONAL qualifier in `grade()`** per the T-450 spec; the arm-failure restore fix D-1 — the T-446 gap closed; the 14-case refusal set) |
| **The gates suite** | `1faf833a898b618de020e3d71682042caf03b050136c6f213ee966697d96e6f6` (63/63; the simulate 18/18) |
| **The live wrapper (the only entry point)** | `1cd01264e7ed5d8f6afc73fa449ec6d2361f9c4999a62ce2507587e5b911ccc8` (`scripts/patches/t451_live_wrapper.py`; the pin set enforced fail-closed BEFORE the link: the payload, the driver, the wrapper, `owner_pub.pem`, the tool) |
| **The owner's public key** | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` (`owner_pub.pem`, git-ignored by rule) |

## The sitting's shape (the proven read class — Tier 2, one go, two invocations)

1. **The owner's preparation (NO lever press yet — the press belongs to the measured step):** with the camera on battery and unplugged — set a non-Provia film sim as the CURRENT config and shoot a photo. **Do not press the lever in this step** (E1: a pre-baseline press would pollute the P24 markers the baseline must capture pre-press).
2. **The baseline tethered capture:** `--sitting baseline` (R1: the OSD layer `0x40D7BCF4`, the view slot `0x413B5B94`, the P24 slot `0x40D65424`; R2: the PB static block) — **running the same gated R1–R5 target set as the post, so every target has a pre-press value** — the staleness falsifier: without it, the post refuses to send anything.
3. **THE SINGLE MEASURED PRESS — which IS the free observation's press (E1's merge):** the owner, unplugged on battery with nothing armed, presses the lever to view the photo just taken, and **reads the small screen** — the free datum folded into the log (the current sim = the draw reads the live config; PROVIA = it defaults; T-344 route (ii), free) — and the SAME press writes the P24 markers the post capture reads. One press, both purposes.
4. **The post capture:** `--sitting post` — gate 0 (the view slot re-read; NULL/invalid -> **the NODE row INCONCLUSIVE ONLY — the P24/PB rows may still discriminate**; the node round SKIPPED, R4/R5 proceeding) -> the node block (only if gated through) -> the PB block -> the P24 block.
5. **The driver-graded verdict, printed with the captured words:** **L2** (fresh, with the baseline delta corroborated) / **SNAP2** (PROVISIONAL on message identity — the markers support the SnapOneHold state) / **INCONCLUSIVE** (the O-conflict rows intact: layer `0x13` with the L-1 markers is a CONFLICT, never L2) — every row pre-declared per the T-450 spec, no capture undecodable without a named offline follow-up.

## The readouts (pre-declared, leg-qualified)

- **L2 (FRESH — the baseline delta corroborating the markers):** T-379's build gate closes — the fix chain runs on its own: the patch build -> the mod image -> the owner's one signing command -> the flash-readiness review on the exact hash -> the merged sitting-2 plan -> the plan-critic -> the owner's Tier-3 go.
- **L2-COMPATIBLE (STALE — the markers present but the baseline cannot corroborate the delta): PROVISIONAL; does NOT close the build gate** (E2) — the named follow-up: a power cycle + a fresh re-baseline + a re-press sitting (the RAM markers do not survive the cycle; the re-run is cheap and the same class).
- **SNAP2 (PROVISIONAL on message identity):** the fix re-sites honestly — the hunt continues on the SNAP2 side with the datum in hand; the readout's qualifier carried (the markers support the state, not a message-word capture).
- **INCONCLUSIVE (the node row via gate 0, or a marker conflict):** the spec's named offline follow-ups; no build; the record states exactly what was captured and why it did not discriminate — **the gate-0 NULL forces the NODE row INCONCLUSIVE only; the P24/PB rows may still discriminate.**
- **A WEDGE:** the protocol standing — the exact round and phase recorded, no re-run that night (the read class has never wedged in any prior sitting, but the rule is the rule).

## The standing statutes

The `.brn` guard (pre-flight + per-round re-guard); the day-of attestation (the card state: `EnablePTPAP.txt` at the root, **no `.brn`/`firmware*` of any name**, the stock file's absence covered); the owner at the camera; the 3600 s host kill; **a NEW log** (the pins stated before the first round); the go pinned to the exact hashes (any camera-side change voids it); the drivers fail-closed afterward (`SESSION_APPROVED=False` verified in source); **the read-only scope: no writes to any camera state beyond the proven hook-slot arm/restore cycle of the read class; NO PROMOTION beyond the sitting's scoped verdict** (the record's grades change only through the promotion gates); **quit Image Capture and Photos, and stop `icdd`, during the session** (the standing USB rule).

## NOT licensed by this go

Any build of the T-379 patch; any mod image work; sitting 2 (the install) — each its own gate. This sitting answers ONE question with ONE proven instrument.
