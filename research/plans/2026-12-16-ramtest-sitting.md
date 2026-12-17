# The RAM-test sitting (the C1 patch's live verification) — the session plan + the Tier-3 go request (2026-12-16)

**Status:** Rev 2 — the design SIGNED OFF @ `ff1b4d0`; the build (T-457 @ `5c6f649` + the one-argument fix @ `676502d`) VALIDATED on the final bytes (the delta-close landed @ `9420cb6`, 27/27); the plan-critic's E1–E5 applied; the conversion check pending. **This plan is the Tier-3 proposal (a NEW payload class — the patch-write class on the proven S6a vehicle): NOTHING runs without the owner's explicit go for this exact plan and its pins. The camera stays off and stock until that go, with the owner at it.**

## The question this sitting answers — with the power cycle as the safety net

Does the C1 patch (216 B) make the lever review draw **the photo's recorded film sim** instead of PROVIA — live, on the patched draw, with the two-photo protocol catching what no offline check can? **RAM-only: nothing is flashed; the power cycle hands the owner back the stock camera byte-for-byte.**

## The pins (the go's coverage; any camera-side change voids the go; verified from the working tree by the lead)

| Artifact | Pin |
|---|---|
| **The patch payload** | `ac48c1efea5eb11fc8158fad4ba75df55a3b4b02717a416a8e666893d08dcee0` (472 B, `build/payloads/t457_patch.bin`) — the S6a self-contained rounds, the `lr` invariant on every exit, the cave's all-zero pre-arm |
| **The patch blob (216 B)** | `981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591` — **re-derived word-for-word from the signed-off design's emulation, never re-typed, single-sourced by the driver, independently verified by the validation's V2** |
| **The session driver** | `eb9c7242726aeb98062d6e0f291c2bfed5adc1c8e11e0cd92534433a45566b46` (the go string `OWNER-GO-T457-RAMTEST`; the cave-first/site-last PHASES; the PATCH_CAVE off fix @ `676502d`; the VERIFY leg's byte-compare; the owner-step segmentation) |
| **The live wrapper (the only entry point)** | `94171d927b36d4f3c0c4e83c2d1d54288bae2208d40a1af107a3ddec469e809d` (the pin set enforced fail-closed pre-link: the payload, the driver, the wrapper, `owner_pub.pem`) |
| **The gates suite** | `7d88707dc20a437952ea609fe91592a3ef87a4c4fd8cab03363033a8117f6c3c` (50/50; the simulate 19/19) |
| **The owner's public key** | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` |
| **The sidc tool (wrapper-enforced)** | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` (`tools/h12/sidc-payload.py`) |

*Known cosmetic (the opportunistic list, non-blocking): the driver's go-string comment carries a stale payload hash — the wrapper's real pin table is the enforcement.*

## The sitting's shape (one tethered install, then the owner's two-photo protocol)

1. **The tethered patch install** (the host legs, ~seconds): the guard → **PATCH_CAVE** (212 B, its internal pre-arm requiring the cave's verified all-zero stock bytes — BLOCKED otherwise, never overwritten blind) → **PATCH_SITE** (the 4 B trampoline last) → **the VERIFY leg** (the never-wedged read vehicle + the host-side byte-compare of all 216 B vs the pinned blob; any mismatch aborts). The log carries the verify result before the owner acts.
2. **The owner, unplugged on battery (nothing armed):** the **bound sequence per the design's §2.4** — **photo A: a `0x8000`-family sim** (e.g., Classic Neg); **photo B: a `0x500`-family sim** (e.g., Sepia); **the live config set to a value C ≠ both** — the binding EXCLUDES the live-config coincidence (a third-value live config means a reading matching C cannot be the patched draw's fresh parse).
3. **The lever review of the SECOND photo** — the patched draw fires on the small screen.
4. **The owner reads the small screen and reports** (the §2.4 pre-declared readings, the rows split per the design's §1.2/§5): the **second photo's sim** = the fresh parse, **the fix works**; the **first photo's sim** = the stale parse, **the fix FALSIFIED**; **band-only (the band drawn, no icon)** = the PB index out of range (`0xD..0x28`) — the design's band-only row; **the stock PROVIA icon shown** = the mode byte not 5 (the gate's stock fallback — indistinguishable from unpatched on that path) or the gate not firing — the inconclusive reading. **Plus the ghosting check on the PATCHED draw:** any bands, artifacts, or visible content around the icon (R1 closing on the only screen that can answer it).
5. **The power cycle clears** — the camera stock again, byte-for-byte.

## The readouts (pre-declared, leg-qualified)

- **The second's sim shown, no ghosting:** the fix WORKS live — R1 closed clean, R2 decided by the gate firing, the freshness proven — **the lead re-tasks step (iii) as its own gated task: the image build** (the F117 proof first; the signed-hash flash-readiness; the merged sitting-2 plan; the Tier-3 install go with the shared-screen scope as the owner's explicit accept/reject).
- **The first's sim shown:** **the fix FALSIFIED on the stale parse** — the design's named freshness gap realized; the design revisits with the datum; nothing proceeds.
- **Band-only:** the PB index out of range (`0xD..0x28`) — the design's band-only row; the design revisits it. **A stock PROVIA icon** (the mode byte not 5, or the gate not firing) — the inconclusive reading merged below.
- **Still PROVIA:** inconclusive (the gate did not fire its context) — the trigger-state question re-examined offline.
- **A wedge:** the protocol standing — the exact round and phase recorded, no re-run that night, the power cycle restores stock. (The write class ran the eighth sitting clean; the read class has never wedged — but the rule is the rule.)

## The statutes

The `.brn` guard (pre-flight + per-round); the day-of attestation (the card state: the owner's photos + the signed candidate as `FPUPDATE.DAT` + `EnablePTPAP.txt` at the root; **no `.brn`/`firmware*` of any name**); the owner at the camera; the 3600 s host kill; **a NEW log with the pins stated before the first round**; the wedge protocol; **RAM-only — the power cycle restores stock**; the go pinned to the exact hashes; the drivers fail-closed afterward; quit Image Capture and Photos, stop `icdd` during the session.

## NOT licensed by this go

The mod image build (step (iii) — the lead re-tasks it as its own gated task on the live success); the owner's signing; the flash-readiness review; the sitting-2 install — each its own gate. **The shared-screen scope decision is DEFERRED: the post-capture reroutes this sitting may exhibit are intended-fresh behavior, NOT scope acceptance — the whole-`0x2050` vs lever-only scope stays the owner's explicit accept/reject at the sitting-2 Tier-3 go.** **This sitting answers ONE question with ONE patch in RAM, and the power cycle ends it.**
