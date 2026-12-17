# The Sitting-2 plan (the C1 install) — the session plan + the Tier-3 go request (2026-12-17)

**Status:** Rev 2 — the design signed off; the image built, signed by the owner,
flash-readiness-reviewed (FLASH-READY @ `4050c1c`) and plan-critic CONVERTED READY (@ `bbeada4` ->
`02f68bf`). **This plan is the
Tier-3 proposal: NOTHING runs without the owner's explicit go for this exact plan and its pins. The
camera stays off and stock until that go, with the owner at it.**

## The pins (any camera-side change voids the go; any re-splice voids the flash-readiness verdict)

| Artifact | Pin |
|---|---|
| **THE SIGNED C1 CANDIDATE (the install content; the flash-readiness verdict quoted for THIS hash only)** | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f` (`build/images/t461-c1-lever-fix-signed.dat`, 165,795,434 B) — the 216 B C1 patch (the site word + the cave, word-for-word from the signed-off design) + the T-402 version scheme; the owner's signature at the trailer (verified two-directionally: `Verified OK` under his key; the refusal under the wrong key) |
| **THE GENUINE-STOCK REVERT (no build — the stock file itself)** | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` — the byte-identical rollback, held open throughout |
| **The key-swap machinery (the install sitting's own boot — the eighth sitting's proven set, unchanged; the full 10-file pin set at full length)** | the slice `03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629` (468 B) / the verify `7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada` (324 B, rebuilt lr-clean) / the driver `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` / the wrapper `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` / `owner_pub.pem` `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` / the delegated T-437 driver `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` / the read vehicle `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` / the sweep vehicle `468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` / the candidate tooling `606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd` / the resigned-stock `866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92` / the sidc tool `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3`. **The driver's `GO_REQUIRED = OWNER-GO-T443-DRYRUN` (the machinery's unchanged invocation token — the sitting-2 go is the OWNER's on THIS plan + the signed pin, recorded at the sitting's log open); `SESSION_APPROVED=False` in the committed source (fail-closed).** |

## The sitting's shape (the install — OK at the confirm is now the DESIGNED action)

1. **The card:** the SIGNED C1 candidate copied as `D:\FPUPDATE.DAT` (the host verifies `1ae11809…` before the copy and after; the stock file NOT on the card; `EnablePTPAP.txt` at the root; **no `.brn`/`firmware*` of any name**).
2. **The priming (the owner's proven sequence):** power on → the update menu path → OK → ~20 s → **the expected refusal screen** ("FIRMWARE FILE IS CORRUPTED" — the candidate failing the stock-key RSA check: the signature gate doing its work).
3. **The cable in + the key-swap legs (the T-443 machinery, the eighth sitting's flow):** the reads, the go/no-go, **the `lr`-clean swap (6 rounds, both copies)**, the verify (the memcmp proving the owner's key in RAM), the re-reads.
4. **THE TERMINUS — THE INSTALL:** unplug → the shooting screen → the menu path → OK → **the confirm screen `2.00 -> 2.00`** (the swapped key passing the camera's own verifier) → **press OK — the designed action this time** → **the ~5-minute update: FULL BATTERY, never touch the camera, never power off** → the post-install reboot.
5. **The post-install verification (the bound two-photo protocol on the INSTALLED mod):** the owner UNPLUGGED ON BATTERY, NOTHING ARMED (the T-367 pattern; the camera now running his installed mod): the live config set to a third value C ≠ both; photo A (a `0x8000`-family sim, e.g. Classic Neg); photo B (a `0x500`-family sim, e.g. Sepia) — the families pre-confirmed in-scope before the sitting; **the lever review of the SECOND photo** → the pre-declared readings: **the second's sim shown = THE FIX WORKS INSTALLED**; the first's = falsified (the stale parse); **band-only = the converter-faithful row (NOT a failure)**; the stock PROVIA icon = the inconclusive row (the mode byte != 5) — **plus the ghosting check on the installed draw** (the only screen that can answer R1). **The version readbacks named:** the display shows "2.00" (major.minor — unchanged appearance); the BT/EXIF/COLDDATA self-reports stay stock-like per T-395's census (the mod's running CurrVer 2.00.00 is invisible at the display level).
6. **THE REVERT HELD OPEN:** the genuine stock file (`3c1c6629…`) as `FPUPDATE.DAT` whenever the owner chooses — `2.00.06 > the modded (2,0,0)` → **the byte-identical rollback**; the mod re-flashable afterwards (the two-file cycle, indefinitely).

## THE SITTING-2 BUTTON CARD (every press named — the only irreversible action is the engine firing on a screen the owner has only ever CANCELLED)

| # | The screen | The press | What happens |
|---|---|---|---|
| 1 | The update screen (eStage=1) | **OK** | The copy+verify+version (~20 s) |
| 2 | **"FIRMWARE FILE IS CORRUPTED / TURN OFF THE CAMERA"** | **NOTHING — plug the cable in with this screen showing** | The priming refusal (the candidate failing the stock-key RSA check) |
| 3 | The USB screen | Nothing | The host key-swap legs (the reads, the swap, the verify, the re-reads) |
| 4 | The host done | **Unplug** | The shooting screen (the bench moment) |
| 5 | The menu path -> the update screen (eStage=1) | **OK** | The copy+verify+version — now against the swapped key |
| 6 | **The confirm `2.00 -> 2.00` (eStage=2)** | **OK — THE DESIGNED ACTION (not CANCEL this time)** | The power-message drawer opens |
| 7 | **eStage=3: the power-message drawer (`PowerMsgDrawer`)** | **OK — THE DESIGNED, ENGINE-FIRING PRESS: THE ONLY IRREVERSIBLE ACTION** | The ~5-minute update begins: **FULL BATTERY, never touch the camera, never power off** |
| 8 | The update completes -> the post-install reboot | Nothing | The two-photo verification follows |

**CANCEL remains the write-free abort at eStage=2 and eStage=3** (the sitting-1 behavior — available at any point before the engine fires; after step 7 begins, the do-not-power-off rule owns the room). **The forbidden presses:** Cancel/Return at eStage=1; Return anywhere; any extra press during the staging/update; any press at the priming refusal screen. **Both confirm screens show the same `2.00 -> 2.00`** (the major/minor display — the discriminator is the CARD HASH, host-verified before the sitting; the offer line is never required per the live PLAY check).

## The risk framing (carried verbatim — read once, slowly)

- **THE BOOT-LOOP HEADLINE: a verifier-reject boot loop is recoverable by NONE OF: a power cycle, a battery pull, a menu reflash, or H13.** The mitigations, on THIS exact hash: the executed-verifier review (**stock == signed on every image-driven leg; the flip controls biting; the verdict equality the load-bearing evidence** — the cave-region flips covered and accounted) + the ROM-leg bound (owner-accepted 2026-12-12/13). The first stage and the NAND header untouched — H13's precondition intact.
- **The shared-screen scope — THE OWNER'S EXPLICIT ACCEPT/REJECT AT THIS GO:** the whole-`0x2050` reroute means the **post-capture previews** and the **`F4000035`-class transitions** also draw through the patch (the post-capture showing the photo's real sim — intended-fresh; the transitions' cosmetic-stale risk per T-448's stale-default note). The readings split: intended-fresh vs stale. **A lever-only scope is a NEW design and chain, NOT available at this go** — accepting the whole-`0x2050` form is the only installable option tonight; rejecting it parks the fix and reopens the route question.
- **X125's harness checklist carried** (all items N/A on the image route: the bootloader copies before CodeSentry, cold caches, no RAM write/hook/payload; the imports pinned). **The delegate check (E4):** the T-443 driver's `live_slot_invariant` checks the **Linux-window slot only** — X125's #3 APP-RW descriptor mismatch is N/A to it (the 6/6 rounds proven live in the eighth sitting).

## The readouts (pre-declared, leg-qualified)

- **The install completes + the second's sim shown, NO ghosting:** THE MISSION'S FIRST REAL MODIFICATION INSTALLED AND VERIFIED — the freshness proven on the installed draw; the chain closes; the revert standing open.
- **The install completes + the second's sim shown, WITH ghosting:** the fix works but R1 resolves AGAINST (the omitted layers' content visible) — **the recourse: the stock revert (the power cycle does NOT fix an installed patch)**; the owner decides immediately.
- **The install completes + band-only:** the converter-faithful row (NOT a failure) — the photo's index out of the drawer range; the design's known divergence; the owner decides on the revert.
- **The install completes + the stock PROVIA icon:** the inconclusive row (the mode byte != 5 on the installed state) — the gate fell back to stock; the design's row; the owner decides on the revert.
- **The install completes + the first's sim shown:** the mod installed but the FIX FALSIFIED on the stale parse — the revert decision comes to the owner immediately (the stock file on the card; the byte-identical rollback).
- **The install refuses (a different gate, a wrong file):** the version model is live-confirmed (the T-402 PLAY check); report; the revert path unaffected.
- **A mid-update failure:** the updater's own handling; **never power off during the update** — the do-not-power-off rule is now the DESIGNED path's rule (the O-VIOL inversion).
- **Any wedge in the key-swap legs:** the protocol standing (the exact round + phase recorded, no re-run that night; the power cycle restores).

## The statutes

The `.brn` guard (pre-flight + per-round); the day-of attestation; the owner at the camera; the 3600 s host kill; **a NEW log with every pin stated before the first round**; the wedge protocol; the go pinned to the exact signed hash (**any re-splice voids the flash-readiness verdict — a fresh review for any new hash**); the drivers fail-closed afterward; quit Image Capture and Photos, stop `icdd` during the session.

## NOT licensed by this go

**This go's scope: the install + the genuine-stock revert whenever the owner chooses. The mod x mod REFLASH is a FRESH Tier-3 go** (not licensed here). Any further modification: its own chain through the same gates. **This sitting installs ONE signed image, verifies it with the owner's own two photos, and holds the byte-identical rollback open the whole way.**

**The boot-loop readout, stated in the table's terms:** if the post-install boot loops (the verifier-reject class), **the recovery is NONE** — that is the risk headline's price, mitigated but not eliminated by the executed review on this exact hash.
