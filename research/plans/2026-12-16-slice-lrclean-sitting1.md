# The slice-route lr-clean dry-run sitting (sitting 1 of the swap phase, the eighth live sitting) — the session plan + the Tier-3 go request (2026-12-16)

**Status:** Rev 1 — the owner's Option-1 route decision recorded (XHF-652); the T-443 build
validated (PASS, the V2 `pre_arm` residual caught, fixed @ `bb98047`, and delta-CONFIRMED @
`eb79e24`); the plan-critic's review of this plan in flight. **This plan is the Tier-3 proposal:
NOTHING runs without the owner's explicit go for this exact plan and its pins. The camera stays
off and stock until that go, with the owner at it.**

## The route, in the owner's own framing (binding on every statement)

**Option 1 — the T-437 live-entry slice + verify route, rebuilt `lr`-clean.** His reasoning
recorded: the alias route only existed to work around T-438's confounded correlate; Option 1
avoids introducing a new non-identity alias risk class, keeps the in-payload `len>0` and
straddle checks, runs fewer rounds, and gives both the sitting-1 swap and the cleanest
discriminating readout. **This is the FIRST CONFOUND-FREE LIVE-ENTRY SAMPLE: with `lr` clean,
the round separates the two binary factors (restored-live / clobbered-lr) that runs 5 and 6
left perfectly correlated. Option 2 (the alias route) is HELD as the fallback if the slice leg
wedges — its readout carrying the n=1 caveat the strategy table's cell implied (per the
strategy critique's residual 2(iii)): a completed alias round would be THAT CLASS'S FIRST LIVE
SAMPLE (n=1), not proof of the class; a wedged alias round refutes the class on that sample.**

## The pins (the go's coverage; any camera-side change voids the go; the final set as
independently verified by the validation §9 and re-hashed by the lead from the working tree)

| Artifact | Pin |
|---|---|
| **The slice payload** | `03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629` (468 B, 4 B spare of the 472 B ceiling, `build/payloads/t443_slice.bin`) — the T-437 S6a shape UNCHANGED, the in-payload `len>0` and straddle checks KEPT; the `lr` discipline (the entry `str lr,[ip,#0x2C]` + the unified-exit `ldr lr,[ip,#0x2C]`; the `maint` call sites `bl maint`/`bx lr`, shared, net-zero bytes); the barriers re-encoded `dsb sy`/`isb sy` (`0xF57FF04F`/`0xF57FF06F`); **every exit path — acting, guard, every refusal — arrives at the `0x4005B8C4` tail with `lr == 0x4005C6F0`** |
| **The verify payload (REBUILT lr-clean)** | `7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada` (324 B, `build/payloads/t443_verify.bin`) — the record contract byte-identical to T-437's; **no SWAP_OK without VERIFY** |
| **The session driver** | `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` (`scripts/patches/t443_session_driver.py`; the go string `OWNER-GO-T443-DRYRUN`) — the single `TableConstructionRefused` class with the lookups INSIDE the handlers (the `pre_arm` escape FIXED and delta-confirmed: a pattern-mismatch PA returns `PREARM_REFUSE {"table": False}`; **the honest scoping stated: all 124 scan-window sections pattern-match in practice**); the `READ_RESTORE` immediate-break in the three legs; the real-end-wall timing (`t1` after `warm_pop()` + `rd(OUT_OFF+0x20)`); no payload-phase double restore; **the gadget-phase double restore stated as a KNOWN residual** (2 calls, never an unverified restore); the pre-link `_spki_ok` with **the joint coverage stated (critic residual 1: the driver-hash-pin property rests on the wrapper pin + the driver's `_spki_ok` jointly)** |
| **The live wrapper (the only entry point)** | `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` (`scripts/patches/t443_live_wrapper.py`) — the complete 10-file pin set enforced fail-closed BEFORE the link, including the delegated T-437 driver `90330acd…` and **the mandatory `owner_pub.pem` pin `14a06c83…`** (the two-directional candidate verify still runs, stated as NOT substituting — a replacement key passes it) |
| **The delegated T-437 driver** | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` |
| **The owner's public key** | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` (`owner_pub.pem`, 451 B; git-ignored by rule) |
| **The read/sweep vehicles** | `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` (`t422_read_code.bin`), `468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` (`t424_sweep_code.bin`) |
| **The candidate tooling / the candidate / the tool** | `606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd` (`t433_candidate_build.py`) / `866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92` (`build/images/t433-resigned-stock.dat`, the owner's signature, unchanged) / `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` (`tools/h12/sidc-payload.py`) |
| **The defective payloads (retained as the sentinel gate's failing references)** | `t433_swap_p1/p2`, `t437_slice`, `t437_verify`, `t440_alias` — the gate fails them ALL (the proof it guards the record) |

## The lr invariant (the sitting's defining change; the X124 blind spot structurally closed)

Every emulator, gate suite and validator now **models the ENTRY `lr` as `0x4005C6F0`** (not 0)
and **asserts it at the tail on every exit path** — acting S1/S2, the guard and double-entry
no-ops, all seven slice E1 sites, slice F1, the verify's E1×4/F0×3 (the validation's own
decoders and path-walking, 64/64 + 46/46 green). The frozen-ICIALLUIS control still FAILS P1/P2;
the `lr`-clobber and address/base mutants are caught; the shipped `bl`/`bx` encodings recomputed
from the final files (the `R_ARM_CALL` relocation lesson verified — no wrong-encoding remnant).

## The sitting's shape (the legs and the round composition)

**R0 -> SCAN -> REVERIFY -> GONOGO -> SWAP(slice) -> REREAD -> DOUBLEREAD** — the read legs
inherited unchanged (live-proven through GONOGO in runs 1–6; the REREAD/DOUBLEREAD legs' first
live execution follows the completed swap leg). **The SWAP leg: the S6a structure — per copy
S1 [0,336) -> S2 [336,451) -> VERIFY; 4 slice pops + 2 verify pops; 16 composed rounds/sitting
(8 per copy).** The refusal map: the read legs' named exits unchanged (R0->10, SCAN->7,
REVERIFY->9, GONOGO->8, REREAD->9, DOUBLEREAD->9); the slice leg's exits — the driver's
`PREARM_REFUSE` -> **rc 6, no swap round armed**; the payload's E1/F1 and the verify's E1/F0 ->
`SWAP_REFUSED` -> **rc 5** (the in-payload `len>0`/straddle refusals included, zero L1 stores);
`SWAP_LIVE_SLOT_FAIL` -> **rc 5**. **THE WEDGE PROTOCOL (the owner's standing rule): if the
sitting WEDGES, record EXACTLY which round and phase it hit (from the log's last lines — the
leg, the round index, the pop: which copy, S1/S2/VERIFY, the op) and STOP — no re-run that
night; the recovery the power-off/battery-pull (a model claim, T-430 §3.4, consistent with the
five observed recoveries); the round+phase the datum for the wedge record.**

## The readouts (leg-qualified, the owner's requirement 3)

- **If the SLICE leg completes:** the wedge is eliminated with the `lr` defect removed —
  **honestly not single-variable** (the SBZ re-encoding and the `maint`-call re-encoding ride
  along; the attribution rests on P1's SBZ exoneration + the complete `lr` mechanism) — the `lr`
  hypothesis strongly supported as the wedge cause (n=1, stated as such); **AND the live-entry
  restore is exonerated on this round and this boot — the n=3 confound broken (scoped: one
  round, one boot, n=1)**; the sitting's criterion achieved: the verify memcmp + the REREAD +
  the owner's CANCEL at the `2.00 -> 2.00` screen, power off.
- **If the SLICE leg wedges:** the `lr` hypothesis is refuted as sufficient — the wedge lives
  elsewhere in the swap class (the correlate resurrects as a candidate, or a third factor);
  **Option 2 returns to the owner as its own decision — the fallback, its readout carrying the
  n=1 caveat: a completed alias round would be that class's FIRST live sample, not proof of
  the class.**
- **A READ-leg wedge:** INCONCLUSIVE for the route; the decision unchanged (the run-5 warm-pop
  precedent keeps the unexplained class in scope for any leg).

## The inherited sections (ALL UNCHANGED from the sixth sitting's plan)

The owner's keypair and signing flow; the candidate's identity (2.00.07, stock-sourced — even
a completed install would be a stock reinstall); the card state (the signed candidate as
`D:\FPUPDATE.DAT` + `EnablePTPAP.txt` at the root; **no `.brn`/`firmware*` of any name
anywhere**; the stock file NOT on the card); the priming sequence; **the eight-step button
card; the forbidden presses; the O-VIOL split; the go-blocking bench items (the detach landing
after a completed swap leg — the first live observation; the C2 visual criterion; the key-leave
`+0x44` residual); the outcome table (the design's §8, 16 rows); and the standing conditions
(the day-of attestation, the 3600 s host kill restated for THIS sitting's composition — the
read legs + the 16-round swap leg, the kill itself unchanged; the `.brn` ban; the no-opening
rule; the drivers locked fail-closed afterward; any camera-side change voids the go)** — all
carried verbatim from `research/plans/2026-12-16-dryrun-sitting1.md`, which this plan
supersedes ONLY in its SWAP-leg payloads, pins and the `lr` invariant. The retirements of the
alias plan apply (the S6a inter-phase residual OBSOLETE — no round ends remapped; the
first-hardware-proof split retired — the first live slice pop is the first hardware test of
the `lr`-clean class).

## The known residuals stated (never hidden)

(1) The gadget-phase double restore (2 calls, never an unverified restore); (2) emulation is
not hardware — the first live slice pop is the first hardware test of the `lr`-clean class;
(3) the red/green LED-to-abort-class mapping PROVISIONAL (two samples, no console capture);
(4) the VA-0-unmapped condition per-boot UNKNOWN; (5) the `pre_arm` scoping: the
pattern-mismatch PA path is FIXED, and all 124 scan-window sections pattern-match in practice.

## Sitting 2 — NOT licensed by this go

Its own Tier-3 go, after this sitting's result: fresh power-on, re-prime, re-swap, verify,
confirm, install — **the candidate's content pinned at THAT go as an install decision.**

## The evidence trail

The T-443 build (`5ba87e8`) · the T-444 validation (`bf6058d`, V1/V3/V4/V5/V6 PASS, the V2
residual caught) · the `pre_arm` fix (`bb98047`) · the delta re-confirmation (`eb79e24`, V2
PASS on the final bytes, the §9 pin set) · Failure X124 + its verifications (T-441 `747ebe5`,
T-442 `e966669`) · the strategy package (`d55ef2d`) + its critique and conversion (`8f208ae`,
`7beb01b`) · the inherited sitting apparatus (the T-430 design rev2; the T-435 census; the
sixth sitting's plan). **Nothing here is live-proven for the `lr`-clean class — the wedge
cause UNKNOWN until this round; the first live slice pop is the test.**

---

*The ask — **OWNER-GO-T443-DRYRUN: your Tier-3 go for the eighth dry-run sitting, the slice
route `lr`-clean, on these exact pins** — the slice `03ca7e22…` (468 B) + the verify
`7d57610c…` (324 B) + the driver `b8075dd1…` + the wrapper `93afa3ba…` (the complete 10-file
pin set incl. your `owner_pub.pem` at `14a06c83…`) + the delegated T-437 driver `90330acd…`
+ the candidate `866dbd8d…` (your signature) + the tooling unchanged. **The risk in your own
framing: the FIRST CONFOUND-FREE LIVE-ENTRY SAMPLE at n=1 — honestly not single-variable (the
SBZ and `maint`-call re-encodings ride along; the attribution rests on P1's SBZ exoneration +
the complete `lr` mechanism); the wedge cause UNKNOWN until this round; Option 2 held as the
fallback if the slice leg wedges, its readout at n=1 (a completed alias round would be that
class's first live sample, not proof of the class).** THE WEDGE PROTOCOL STANDING: a wedge
records the exact round + phase (the copy, S1/S2/VERIFY, the op) and STOPS — no re-run that
night; the recovery the power-off/battery-pull (in-RAM only, nothing flashed; the power-cycle
recovery a model claim). The sitting: the button card's eight steps (unchanged), a NEW log,
your day-of attestation, you at the camera, the 3600 s kill, the stop conditions, the
leg-qualified readouts, sitting 1 only, **NO INSTALL under any outcome**, the only flash path
the forbidden O-VIOL engine firing. Your go for this sitting, on the day you choose.*
