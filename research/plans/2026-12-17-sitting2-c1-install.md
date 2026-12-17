# The Sitting-2 plan (the C1 install) — the session plan + the Tier-3 go request (2026-12-17)

**Status:** Rev 1 — the design signed off; the image built, signed by the owner, and
flash-readiness-reviewed on the exact hash; the plan-critic's review pending. **This plan is the
Tier-3 proposal: NOTHING runs without the owner's explicit go for this exact plan and its pins. The
camera stays off and stock until that go, with the owner at it.**

## The pins (any camera-side change voids the go; any re-splice voids the flash-readiness verdict)

| Artifact | Pin |
|---|---|
| **THE SIGNED C1 CANDIDATE (the install content; the flash-readiness verdict quoted for THIS hash only)** | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f` (`build/images/t461-c1-lever-fix-signed.dat`, 165,795,434 B) — the 216 B C1 patch (the site word + the cave, word-for-word from the signed-off design) + the T-402 version scheme; the owner's signature at the trailer (verified two-directionally: `Verified OK` under his key; the refusal under the wrong key) |
| **THE GENUINE-STOCK REVERT (no build — the stock file itself)** | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` — the byte-identical rollback, held open throughout |
| **The key-swap machinery (the install sitting's own boot — the eighth sitting's proven set, unchanged)** | the slice `03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629` (468 B) / the verify `7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada` (324 B, rebuilt lr-clean) / the driver `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` / the wrapper `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` (the pin set incl. `owner_pub.pem` `14a06c83…`) / the delegated T-437 driver `90330acd…` / the candidate tooling `606f629b…` / the sidc tool `5cc2c9b5…` |

## The sitting's shape (the install — OK at the confirm is now the DESIGNED action)

1. **The card:** the SIGNED C1 candidate copied as `D:\FPUPDATE.DAT` (the host verifies `1ae11809…` before the copy and after; the stock file NOT on the card; `EnablePTPAP.txt` at the root; **no `.brn`/`firmware*` of any name**).
2. **The priming (the owner's proven sequence):** power on → the update menu path → OK → ~20 s → **the expected refusal screen** ("FIRMWARE FILE IS CORRUPTED" — the candidate failing the stock-key RSA check: the signature gate doing its work).
3. **The cable in + the key-swap legs (the T-443 machinery, the eighth sitting's flow):** the reads, the go/no-go, **the `lr`-clean swap (6 rounds, both copies)**, the verify (the memcmp proving the owner's key in RAM), the re-reads.
4. **THE TERMINUS — THE INSTALL:** unplug → the shooting screen → the menu path → OK → **the confirm screen `2.00 -> 2.00`** (the swapped key passing the camera's own verifier) → **press OK — the designed action this time** → **the ~5-minute update: FULL BATTERY, never touch the camera, never power off** → the post-install reboot.
5. **The post-install verification (the bound two-photo protocol on the INSTALLED mod):** photo A (a `0x8000`-family sim, e.g. Classic Neg); photo B (a `0x500`-family sim, e.g. Sepia); the live config a third value → **the lever review of the SECOND photo** → the pre-declared readings: **the second's sim shown = THE FIX WORKS INSTALLED**; the first's = falsified (the stale parse); band-only = the index row; the stock PROVIA icon = the gate-fallback/inconclusive row — **plus the ghosting check on the installed draw** (the only screen that can answer R1) and the settings-level version readbacks.
6. **THE REVERT HELD OPEN:** the genuine stock file (`3c1c6629…`) as `FPUPDATE.DAT` whenever the owner chooses — `2.00.06 > the modded (2,0,0)` → **the byte-identical rollback**; the mod re-flashable afterwards (the two-file cycle, indefinitely).

## The risk framing (carried verbatim — read once, slowly)

- **THE BOOT-LOOP HEADLINE: a verifier-reject boot loop is recoverable by NONE OF: a power cycle, a battery pull, a menu reflash, or H13.** The mitigations, on THIS exact hash: the executed-verifier review (**stock == signed on every image-driven leg; the flip controls biting; the verdict equality the load-bearing evidence** — the cave-region flips covered and accounted) + the ROM-leg bound (owner-accepted 2026-12-12/13). The first stage and the NAND header untouched — H13's precondition intact.
- **The shared-screen scope — THE OWNER'S EXPLICIT ACCEPT/REJECT AT THIS GO:** the whole-`0x2050` reroute (the after-shot previews also drawing the photo's real sim) vs a lever-only scope (which would be a NEW design — a re-site, a new chain). The readings split stated: intended-fresh vs stale.
- **X125's harness checklist carried** (all items N/A on the image route: the bootloader copies before CodeSentry, cold caches, no RAM write/hook/payload; the imports pinned).

## The readouts (pre-declared, leg-qualified)

- **The install completes + the second's sim shown, no ghosting:** THE MISSION'S FIRST REAL MODIFICATION INSTALLED AND VERIFIED — the two-photo freshness proven on the installed draw; the record's chain closes; the revert standing open.
- **The install completes + the first's sim shown:** the mod installed but the FIX FALSIFIED on the stale parse — the revert decision comes to the owner immediately (the stock file on the card; the byte-identical rollback).
- **The install refuses (a different gate, a wrong file):** the version model is live-confirmed (the T-402 PLAY check); report; the revert path unaffected.
- **A mid-update failure:** the updater's own handling; **never power off during the update** — the do-not-power-off rule is now the DESIGNED path's rule (the O-VIOL inversion).
- **Any wedge in the key-swap legs:** the protocol standing (the exact round + phase recorded, no re-run that night; the power cycle restores).

## The statutes

The `.brn` guard (pre-flight + per-round); the day-of attestation; the owner at the camera; the 3600 s host kill; **a NEW log with every pin stated before the first round**; the wedge protocol; the go pinned to the exact signed hash (**any re-splice voids the flash-readiness verdict — a fresh review for any new hash**); the drivers fail-closed afterward; quit Image Capture and Photos, stop `icdd` during the session.

## NOT licensed by this go

Any further modification (each its own chain through the same gates); the mod x mod reflash beyond the sitting's own scope; sitting-3 anything. **This sitting installs ONE signed image, verifies it with the owner's own two photos, and holds the byte-identical rollback open the whole way.**
