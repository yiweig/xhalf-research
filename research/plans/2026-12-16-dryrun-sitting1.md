# The dry-run sitting (sitting 1 of the swap phase) — the session plan + the Tier-3 go request (2026-12-16)

**Status:** Rev 1 — the build validated (five validation passes, the owner-directed restructure, the
closure) + the build package critiqued **READY** (`7e3d5a6`). **This plan is the Tier-3 proposal:
NOTHING runs without the owner's explicit go for this exact plan and its pins. The camera stays off
and stock until that go, with the owner at it.**

## The pins (the go's coverage; any camera-side change voids the go)

| Artifact | Pin |
|---|---|
| **The swap payload, phase-1** | `60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed` (472 B — frozen, interpreter-proven) |
| **The swap payload, phase-2** | `66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4` (472 B — frozen, interpreter-proven; the constant-restore + the record-vs-expected compare) |
| **The session driver** | `24d18623746d352c031b2b49e5973738d705ff8dc76b2df893bfdc9a3e34226c` (`scripts/patches/t433_session_driver.py`) — **invoked via the import path (`real_run`), NOT `--run`** (the critic's E3): the session log states the exact invocation before the first round |
| **The candidate tooling** | `606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd` (`scripts/patches/t433_candidate_build.py`) |
| **The candidate** | **PENDING the owner's signing step** (below): the final SHA stated in the session log before the first round (the go-pinning rule). **The offline verify is the sitting-1 go gate: the candidate must PASS against the owner's public key AND FAIL against the stock key before the sitting starts** (the tooling's `verify`, two-directional, fail-closed on any missing input) |

**The evidence split (the build's Appendix E (a), stated here per the plan-carry):** the VEHICLE
bytes (the read/sweep images) are pinned on the T-422/T-424 gates' evidence; the SESSION behavior
(the driver's legs, the counter discipline, the restore gating) is pinned on the counter-aware
re-proof (`tests/t434-counterproof.py` 17/17 + `tests/t434-session.py`'s scenarios incl.
DOUBLEREAD) — **harness + ARM emulation, not hardware traffic**: the first live round is also
the first hardware proof of the session flow.

## The owner's offline preparation (his machine; the private key never enters the repo)

```sh
# 1. the keypair (once; mode 0600; never committed, never shared)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out owner_priv.pem
openssl rsa -in owner_priv.pem -pubout -out owner_pub.pem

# 2. the signing (the tooling emits the unsigned container + the signed-data blob; the exact
#    output paths are in the tooling's manifest)
openssl dgst -sha256 -sign owner_priv.pem -out V.bin signed-data.bin
```

**The full preparation flow (each step's actor named):**

1. **The host** runs the tooling's build: it emits the unsigned container
   (`build/images/t433-unsigned.dat`), the signed-data blob
   (`build/images/t433-signed-data.bin`), and the manifest with the exact commands.
2. **The owner** (his machine, offline) signs the signed-data blob —
   `openssl dgst -sha256 -sign owner_priv.pem -out V.bin build/images/t433-signed-data.bin` —
   and hands the host **`V.bin` + `owner_pub.pem` only**. The private key never leaves his
   machine and never enters the repo.
3. **The host** runs the tooling's splice (the container + the owner's `V.bin` + the
   version-field immediates -> the final candidate), then the two-directional verify —
   `python3 scripts/patches/t433_candidate_build.py verify` (the candidate must PASS against
   `owner_pub.pem` AND FAIL against the stock key; any missing input => refusal; the manifest
   carries the exact paths) — records the final candidate SHA in the session log before the
   first round, and copies the candidate to the card as `D:\FPUPDATE.DAT` (the last step
   before the sitting).
4. **The candidate's identity:** **container version 2.00.07 (stock-sourced content: the APP
   bytes are stock; `2.00.07 > 2.00.06` is what passes O-SEEN's version leg)** — the
   installable content byte-identical to the stock 2.00.06; even a completed install of it
   would be a stock reinstall.

## Step 0 — the priming (the day-of, at the camera)

- **The card:** the signed candidate as `D:\FPUPDATE.DAT` + `EnablePTPAP.txt` at the root; **no
  `.brn`/`firmware*` of any name anywhere**; the genuine stock file is NOT on the card (the
  candidate replaces it — the design's option (b), no card change at any point).
- Power on → the update menu → the staging (~20 s) → **the EXPECTED `BrokenFW!` refusal** (the
  menu verify-fail state — the design's §4.1): **dismiss the dialog, back out of the menu, STAY
  ON** — powering off would void the priming; the branch is the validated benign one (it returns;
  no engine, no reboot, no power-off call; the menu path has no turn-off prompt of its own).
- **The button discipline (the design's §4.6 table, hard rules):** **OK at eStage=1 ONLY**;
  **NEVER Cancel/Return at stage 1** (the stage-1 divergence: the para-save chain can write the
  camera's own settings files); CANCEL only on the post-verify screen; Return is a forbidden press
  (unmapped); any extra press during the in-flight staging/verify = stop.
- Cable in with the camera never powering off.

## The host legs (the lead's; the owner at the camera; the driver's `real_run` path)

**R0 → SCAN → REVERIFY → GONOGO → SWAP → REREAD → DOUBLEREAD** (the validated order — the GO leg
LAST among the new-address reads; the design's §4). Every leg's hook-restore is **gated** (the
E1 fix: a failed restore fails the leg — rc 0 or the named refusal, never a pass with the hook
unverified). The SWAP leg: **R40-P1 → R40-P2 → R60-P1 → R60-P2** (each copy's two phases sequential;
the remap live only across each seconds-wide inter-round gap — the S6a state). **The refusal map
(the named exits):** R0→10, SCAN→7, REVERIFY→9, GONOGO→8, the SWAP pre-arm→6, REREAD→9,
DOUBLEREAD→9, the in-gap corruption→5, the two-PAGE/no-GO anomalies→7/8. **Any refusal, abort,
pre-arm mismatch, or restore failure = STOP — no patch-and-rerun in the sitting** (the owner's
standing rule); the drivers lock fail-closed.

## The owner's verify (the sitting's terminus)

1. The menu's eStage=1: press **OK** (the copy+verify+version runs, ~20 s — the post-swap attempt).
2. **The eStage=2 confirm screen = O-SEEN** (verify-pass + version-pass = the screen REACHED —
   **the screen's appearance is the cue; it shows `2.00 -> 2.00`** (major/minor only — do not
   expect a version string). Any `BrokenFW!` instead = the O-BROKENFW row.
3. **Press CANCEL on that screen** (the write-free chain; the staged file left unchanged) →
   back out → **power off**. The sitting ends there. **NO INSTALL UNDER ANY OUTCOME.**
4. **The forbidden presses:** OK at eStage=2/3; Cancel/Return at eStage=1; Return anywhere;
   any extra press in flight. **The O-VIOL split (the design's §8):** found ON the eStage=3
   screen with OK unpressed → press CANCEL (write-free), power off, report; **if OK at eStage=3
   was pressed and the engine fired → DO NOT POWER OFF WHILE IT RUNS — wait for the Done/fail
   screen, then power off and report** (the re-signed-stock candidate makes a completed install
   a stock reinstall; the mid-write cut is the only unrecoverable outcome).

## The go-blocking bench items (confirmed at the sitting, before the CANCEL)

1. **The C2 visual criterion:** the code proves the drawer and the format string; the screen's
   *appearance* is not statically validatable — the owner confirms the screen he sees matches the
   mapped cues (the version-message screen after the staging) before pressing CANCEL. Any
   mismatch = stop.
2. **The key-leave `+0x44` residual:** the bounded link — any unexpected UI behavior at the
   cancel = stop.

## The outcome table

The design's §8 (**16 rows, cited in full**): **O-SEEN** (the terminus above), O-PRIME (the
expected priming refusal), O-RES/O-NR/O-AMB/O-FAULT/O-NOGO (the scan and GO legs), O-CANCEL,
O-FORBID, **O-VIOL** (the split recovery), O-REF, **O-BROKENFW** (the menu verify-fail state —
the precedence rule: the more specific row wins over O-REF; the priming-time `BrokenFW!` is
O-PRIME), O-OLDERVER, O-GATEFAIL, O-COPYFAIL, **O-AB** (the pre-write abort). Every row carries
its recovery; every failure of this sitting ends in **no install + a named recovery +
power-off-clean**.

## The residuals stated for this go decision (the critic's ordered six)

1. **The TOCTOU quantified residual:** a non-stock span landing at a low-12-valid address between
   the pre-arm and the payload's live checks → the worst case is a transient 451 B in-RAM
   corruption, the F0 restore, **no flash on any path** — under the stop discipline.
2. **The S6a inter-phase state:** the remap live across each seconds-wide gap (the hook already
   restored per round); the recovery = power cycle.
3. **The R0 leg's CP15 limit:** the host-side descriptor pins only (the CP15 registers have no
   proven read vehicle) — stated, never silent.
4. **The P2 F1 model-inconclusive:** the emulator-vs-hardware bound on the payload's refusal path.
5. **The key-leave `+0x44` bounded link** (the bench item above).
6. **The unmeasured visual criterion** (the bench item above).

## The standing conditions (unchanged)

The day-of attestation (the card state as above; the owner at the camera; the stock file's
absence covered; **the driver's `.brn` pre-flight + per-round re-guard run as built**); the host-side session kill **3600 s** (the lead-set total for the sitting's ~93
rounds — distinct from the per-round 30 s ceiling the driver enforces); the `.brn` ban; the no-opening rule; the drivers locked
fail-closed afterward; **any camera-side change voids the go**; the scan's classification rule (the
PEM-B64 pair-at-`+27` counts as ONE candidate; no-context => OTHER) carried from the design's
§4.2. **The recovery story (confirmed against the
version-gate findings): power cycle first — the real key back in every copy; the candidate is the
re-signed stock, so even the O-VIOL worst case is a stock reinstall; the genuine stock file's menu
route for any revert.**

## Sitting 2 — NOT licensed by this go

Its own Tier-3 go, after this sitting's result: fresh power-on, re-prime, re-swap, verify, confirm,
install — **the candidate's content pinned at THAT go as an install decision.**

## The evidence trail

The design (`research/patches/T-430-swap-design-rev2.md` + Appendices A–E) · the five validation
reports (`research/validation/T-433{,b,c}.md`, `T-434{,b}.md`) · the build report
(`research/patches/T-433-build.md`) · the build-package critique + the READY (`2f6cb9b` +
`7e3d5a6`) · the confirm/cancel census (`be3a671` + `3f51f4a`) · the kill-criterion census
(`683b920` + `51c1805`) · the two-chunk structure (`6657d27` + `d6cc85b`) · the writer census
(`6daf07a`).

---

*The ask: your Tier-3 go for this exact plan — the sitting above, at the camera, on the day you
choose. The go covers sitting 1 only; nothing installs; **no leg of this plan writes flash — the only
flash path is the forbidden O-VIOL engine firing (the do-not-power-off rule)**.*
