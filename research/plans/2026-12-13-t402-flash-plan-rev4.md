# T-377/T-402 — the first flashed mod: the flash plan (Rev 4, the new version scheme)

**Status: the Rev 4 update of the flash plan (superseding the Rev 2/3/3a document for the version scheme and the revert; the PLAY check's completed result recorded). Pending the plan-critic sign-off and the owner's Tier-3 flash decision on the exact hash below.**

## THE RISK HEADLINE (unchanged, first)

**A verifier-reject boot loop is recoverable by NONE of: a power cycle, a battery pull, a menu reflash, or H13.** The mitigations: the executed-verifier review on the exact new hash (stock == mod on every image-driven leg; the in-range flipped-byte negative control diverges and bites; the blob-region flip inert, boundary documented) and the owner-accepted ROM-leg bound (dated 2026-12-12/13 — see the completed evidence below).

## The images (the owner's new scheme, 2026-12-13)

| Image | Version | Full SHA-256 | The diff vs stock |
|---|---|---|---|
| **The mod** | container **2.00.07** / running CurrVer **2.00.00** | `a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557` | exactly 7 bytes / 5 runs: the OFF→ON edit; the container FFSD rev digit `36→37`; the two CurrVer immediates `06→00`; the recomputed `0x1FC` correction word |
| **The revert** | the stock (2.00.06) | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | **NOT A BUILD — the genuine, byte-identical stock file itself** |

Host-verify both hashes before ANY copy to a card. The mod: the F117 round-trip re-proven; the protected regions byte-identical; the version read-backs (the candidate FFSD (2,0,7); the running CurrVer (2,0,0)); the executed-verifier review PASSED on this exact hash (@ `21504b3`).

## The version scheme: the two-file cycle (no ladder)

The gate compares the **candidate container's version** against the **running APP's hard-coded CurrVer** (validated T-392/T-393; live-confirmed by the PLAY check's refusal, 2026-12-13). The cycle, byte-proven on the built images:

| Running | Candidate | Decision |
|---|---|---|
| stock (2.00.06) | the mod (2.00.07) | **install** — the first flash |
| the mod (2.00.00) | the genuine stock (2.00.06) | **install — the true byte-identical rollback** |
| the mod (2.00.00) | the mod (2.00.07) | install — a reflash |
| stock (2.00.06) | stock (2.00.06) | refuse — equal (the live-observed case) |

**Every future mod reuses 2.00.07** — no version escalation, ever. The effects while modded (validated): the version display shows "2.00" (major.minor — unchanged appearance); the offer line reads the candidate (the mod's flash attempt shows "2.0007"; the stock revert's "2.0006"); the rev-bearing self-reports still read 2.0006 (the BT `DscFwVersion` handshake, the getters feeding the CLBT OSDs / the device-info dump / COLDDATA) while the EXIF/XMP/movie/SD-log strings are major.minor-only ("2.00") — **no in-APP comparison exists (the census's bounded scope; the phone app's own comparison policy is unheld and stays UNKNOWN)**; the anti-downgrade protection is disabled while modded for anything ≥ (2,0,1) — the deliberate cost, restored on the stock revert. **A nuance honestly stated:** 1.x-line officials (major 1 < 2) would still be refused even while modded.

## THE GATING OWNER CHECK — COMPLETED (2026-12-13)

The PLAY check **passed live**: the stock file (SHA `3c1c6629…`) on the card; the update confirm (the OK of the cancel/ok dialog); **the camera refused** — ~20 s of processing (the staging of the 165 MB file + the verification before the compare), then the "latest firmware already installed"-class warning. **The version model is live-confirmed: equal refused, no flash worker called.** The observed UI details recorded on XHF-612 (the offer line not shown on this path; the staging delay; the dialog). **The check stands as the gate with its completed result — the mod flash will be the accept side's first live exercise.** The file is OFF the card (removed after the check).

## The flash sequence (each step: the owner's action, on the go for the exact hash `a6a2b62c…`)

1. **The mod flash (full battery):** the new mod (host-verified) copied as `FPUPDATE.DAT`; the update menu; the confirm (OK); the ~5-minute update — **full battery; never power off, never touch the camera during it**. (The offer line — "2.0007" — may appear as a secondary check, but the completed PLAY check showed it is not always drawn on the confirm path: it must NOT be required; the confirm proceeds regardless); the camera restarts running the mod (its self-reports stay 2.0006; the gate runs at (2,0,0)).
2. **The verification:** POWER MANAGEMENT → AUTO POWER OFF: the sixth option cell shows **"ON"** (in the active language). If the marker does NOT show: a verification failure — report; the recovery is the stock revert below.
3. **The revert (whenever you choose):** the **genuine stock file** (host-verified `3c1c6629…`) as `FPUPDATE.DAT`; the confirm; the stock behavior returns — **the true byte-identical rollback, the scheme's point.** The mod can be re-flashed afterwards (2.00.07 > the restored (2,0,6)) — the two-file cycle, indefinitely.

## The flash-readiness evidence (on the exact hash)

- **The executed verifier (the owner's requirement):** the APP's own `0x40000338` routine emulated over stock and the new mod — **identical on every image-driven leg**; the in-range flipped-byte control diverges and bites (@ `21504b3`, 26 checks reproduced by the lead).
- **The ROM-leg bound — owner-accepted, with the COMPLETED evidence:** T-399's cross-version diff (the header and all part descriptors fully classified, no unexplained field; the RECOMPUTED class has 0 container members) + T-401's trailer census (T-401's trailer census (**no reader in the held code**; the summed range exactly `[0,T)`; the sole whole-file reader among the APP's update-file consumers a disabled stub; **`V` dispositioned non-verifier in the held code — `V`'s purpose stays UNKNOWN from the bytes (T-117 §8.4); the T-399 STOP-as-named-candidate was closed by the T-401 census's outcome (ii), not by proving `V` was never a candidate**)) — both validated; the rationale correction dated (the bound concerns the APP verifier's ROM block-read services, accepted on the official-update argument plus this evidence).
- **The failure modes, split:** the mod install refuses (a different gate or a wrong file — the version model is live-confirmed; report); an error-return mid-flash (the updater's own handling; never power off; report); a first-stage load failure (H13's scoped model, static); **a verifier reject at boot (the boot loop — the risk headline).**

## The standing rules

The flash is Tier 3: **the owner's explicit go for the exact hash `a6a2b62c…` — and this go covers BOTH steps: the mod flash AND, whenever the owner chooses, the genuine-stock revert (the stock hash `3c1c6629…`, no build or review needed for it)**. A revert after a delay is still this go's scope (the stock file is the owner's own, hash-pinned here); any MODIFIED revert would be a new go. The go-pinning rule applies (any change to the image voids the request). The first stage and the NAND header: never touched (verified). The card holds `FPUPDATE.DAT` only during an active update step (removed after). On any refusal, error, or unexpected behavior: **stop and report.**

**Pre-declared outcomes:** (i) the mod installs; the marker shows — the pipeline proof; (ii) the mod install refuses — a different gate or a wrong file; report; (iii) a mid-flash failure — the split above; report; (iv) the marker fails to show — the verification failure; the stock revert recovers.
