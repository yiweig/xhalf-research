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
| **The session driver (the T-437 S6a rebuild @ `069db04`, validated PASS @ `400b844`)** | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` (`scripts/patches/t437_session_driver.py`) — the six-leg slice/verify structure (per copy S1 [0,336) → S2 [336,451) → VERIFY; 6 swap rounds, 8 run_rounds incl. pre-arms); the kernel-PA pre-write raise; the honesty chain (the driver never reports OK without the verify) |
| **The swap payload, SLICE (the real-ISB rebuild)** | `0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0` (468 B, `build/payloads/t437_slice.bin`) — the maintenance `[DCCMVAU, DSB, TLBIMVA, DSB, ISB(c7,c5,4)]` in the remap AND the restore blocks; zero ICIALLUIS; **E1's qualified rule: no successful/E1/F0 round ends remapped; the F1 path is the LOUD failure report (the driver aborts; the power cycle clears)** |
| **The swap payload, VERIFY (read-only)** | `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda` (316 B, `build/payloads/t437_verify.bin`) — zero MCR, never remaps; the full memcmp + the `OUT+0x34 == REQ+8` record check; **load-bearing: a slice's status 1 is NOT content proof — the verify + the REREAD are** |
| **The previous payloads (FROZEN — superseded by the rebuild; retained as the ICIALLUIS-class reference the new census FAILS)** | `60abdfb6…`/`66147bc2…` (the run-5 wedge's named candidate; the decoder rule born of it) |
| **The canonical live wrapper (the invocation, committed + hash-pinned; the T-437 wrapper)** | `aff14dd531aeaca651059c13dc2613be39222f38e1d25b0bb006b35405f34541` (`scripts/patches/t437_live_wrapper.py` — re-pinned to the new payloads/driver) — **the invocation pin: the wrapper's own pre-flight (the six repo-file pins, fail-closed BEFORE the link) → `link.reconnect(...)` → `real_run(mod, io, link, owner_pem)`** — the reconnect is part of the pinned invocation (its omission was the refused sitting's host-side lesson); the new session log states both SHAs before the first round |
| **The candidate tooling** | `606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd` (`scripts/patches/t433_candidate_build.py`) |
| **The candidate (SIGNED — the owner's signature on it; the refused sitting already ran with this exact file)** | `866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92` (`build/images/t433-resigned-stock.dat`) — **the offline verify PASSED both directions before the refused sitting** (rc=0 "Verified OK" vs `owner_pub.pem`; rc=1 the required refusal vs the stock key); the verify is re-run in the next sitting's pre-flight |

**The bootstrap order, accepted explicitly (the critique's F4):** the session's `jpg_handle` enumeration runs BEFORE the first `.brn` guard — a divergence from the proven drivers' order, accepted with this rationale: both listings are pre-arm, read-only card enumerations (0x1007/0x1008); the guard still gates EVERY arm; the divergence lives in the bootstrap, never in the round bodies.

**The fresh-go's bench residuals (T-434c's, live-only proofs — the first live round's own acceptance gates, with the driver's REAL log tokens):** (1) **M3 the handle-value** — the first round reaching `R0: 128-slot window dump PASS` is the proof (a wrong-but-present handle yields `READ_STATUS` refusals before that line: INCONCLUSIVE, stop); (2) **M4 the arm-vs-slot** — the driver's arm prints only on FAILURE (`ARM {target:#x} FAIL`); success is SILENT — the in-flight proof is the round's own subsequent lines: no `ARM ... FAIL`, then the acceptance triple reading back exact (status 1 / the counter advanced / the count exact) in the leg's round record; (3) **the reconnect/C-3 path** — the first reconnect's `BRN GUARD: PASS` under the anchored generation is the proof. Each is the first round's own gate, not a separate step.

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

## Step 0 — the priming (the day-of, at the camera; the owner's PROVEN sequence)

- **The card:** the signed candidate as `D:\FPUPDATE.DAT` + `EnablePTPAP.txt` at the root; **no
  `.brn`/`firmware*` of any name anywhere**; the genuine stock file is NOT on the card (the
  candidate replaces it — the design's option (b), no card change at any point).
- Power on → the update menu → **OK at eStage=1** → the staging (~20 s) → **the EXPECTED refusal
  screen — the code-predicted wording: "FIRMWARE FILE IS CORRUPTED" / "TURN OFF THE CAMERA"**
  (the candidate's verify fails at RSA against the stock key — the T-435 census's mapped screen
  text from the draw calls; the `BrokenFW!` string is log-only, never drawn).
- **PRESS NOTHING. Plug the cable in with the refusal screen showing** (the owner's proven
  sequence from the T-421/T-424/T-427 sittings — the live-proven attach path, code-confirmed
  with no cache or rootfs operation). **The camera never powers off between the priming and the
  cable; no menu-exit step exists or is needed** — the stage-1 back path (the settings-save
  chain) is NEVER TOUCHED by this flow.
- The dialog's keys are INERT at the refusal state (the census: the handlers no-op) — any press
  there is off-card: stop.

## The host legs (the lead's; the owner at the camera; the driver's `real_run` path)

**R0 → SCAN → REVERIFY → GONOGO → SWAP → REREAD → DOUBLEREAD** (the validated order — the GO leg
LAST among the new-address reads; the design's §4). Every leg's hook-restore is **gated** (the
E1 fix: a failed restore fails the leg — rc 0 or the named refusal, never a pass with the hook
unverified). The SWAP leg: **R40-P1 → R40-P2 → R60-P1 → R60-P2** (each copy's two phases sequential;
the remap live only across each seconds-wide inter-round gap — the S6a state). **The refusal map
(the named exits):** R0→10, SCAN→7, REVERIFY→9, GONOGO→8, the SWAP pre-arm→6, REREAD→9,
DOUBLEREAD→9, the in-gap corruption→5, the two-PAGE/no-GO anomalies→7/8. **Any refusal, abort,
pre-arm mismatch, or restore failure = STOP — no patch-and-rerun in the sitting** (the owner's
standing rule); the drivers lock fail-closed. **THE WEDGE PROTOCOL (the owner's standing rule,
2026-12-16): if the sitting WEDGES, record EXACTLY which round and phase it hit (from the log's
last lines — the leg, the round index, the op) and STOP — no re-run that night; the recovery the
power-off/battery-pull; the round+phase the datum for the wedge record.**

## The owner's verify (the sitting's terminus)

0. **The cable comes out (the host's legs done): the detach from the refusal-attach state.**
   The code's PROVISIONAL-benign verdict (the T-435 census): the detach posts `0xF0000045` →
   `usbModeSet(0)` → the landing is the **shooting/live-view screen** (or, per the runtime
   boot-key mask, the playback screen — both benign; no reboot, no forced power-off, no return
   to the refusal screen; **no Linux restart, cache drop, or remount anywhere on the path** —
   the swapped key's caches survive exactly as T-429 mapped). **The first live observation of
   this state is the bench moment: the shooting (or playback) screen appearing = proceed; ANY
   other outcome — a reboot, a power-off prompt, an unexpected screen — = STOP: the swap is
   lost, the sitting INCONCLUSIVE, nothing was written.**
1. From the landing screen: your normal menu path (the stable one) to the firmware update item;
   the update screen's eStage=1: press **OK** (the copy+verify+version runs, ~20 s — the
   post-swap attempt).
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

1. **The detach landing (the first live observation of the refusal-state detach):** the shooting
   (or playback) screen appearing on unplug = the benign landing, proceed; anything else = stop
   (the swap lost, INCONCLUSIVE, nothing written).
2. **The C2 visual criterion:** the code proves the drawer and the format string; the screen's
   *appearance* is not statically validatable — the owner confirms the screen he sees matches the
   mapped cues (the version-message screen after the staging) before pressing CANCEL. Any
   mismatch = stop.
3. **The key-leave `+0x44` residual:** the bounded link — any unexpected UI behavior at the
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

## The button card (the single card — every control named; any press not on this card = STOP)

| # | The screen you'll see | The control you press | What happens (code-mapped, T-435) |
|---|---|---|---|
| 1 | The update screen (eStage=1, the arm) | **OK** | The copy+verify+version runs (~20 s) |
| 2 | **"FIRMWARE FILE IS CORRUPTED" / "TURN OFF THE CAMERA"** + the warning icon (the refusal — the code-predicted wording) | **NOTHING — plug the cable in with this screen showing** | The camera enters USB mode (the live-proven path; the caches untouched; the stage-1 back path never touched) |
| 3 | The USB screen (black, the USB indicator) | Nothing — the host legs run | R0 → scan → re-verify → go/no-go → the swap → the re-reads (the driver's gated legs) |
| 4 | The host done — the cable comes out | **Unplug** | **The shooting (or playback) screen — benign, the caches intact (PROVISIONAL; the bench item above: anything else = STOP, INCONCLUSIVE, nothing written)** |
| 5 | The shooting (or playback) screen | **Your normal menu path** to the firmware update item | The stable menu navigation you know (the path may save the camera's own settings file — the pre-accepted class) |
| 6 | The update screen (eStage=1) | **OK** | The copy+verify+version runs (~20 s) — now against the swapped key |
| 7 | **"2.00 -> 2.00"** (the version-message screen — the screen's APPEARANCE is the cue) | **CANCEL** | The write-free cancel chain → the cancel drawer |
| 8 | **"FIRMWARE UPDATE / HAS BEEN CANCELED. / TURN OFF THE CAMERA."** + the warning icon | **Power off** | The designed exit — the keys are CLEARED at this state (the handlers no-op); power off is the intended path; press nothing else |

**The forbidden presses (unchanged):** OK at eStage=2 (it would advance toward the install
boundary — the O-FORBID row) or at eStage=3; Cancel/Return at eStage=1; Return anywhere; any
extra press during the in-flight staging/verify; any press at the refusal screen (step 2 — the
keys are inert). **The O-VIOL split stands as the design's §8 states it.**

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

*The ask — **THE DECISION PACKAGES (two decisions, NOT a sitting go): (1) the new payload pins** — the slice `0414a294…` (468 B; 4 B spare — the consequence CONFIRMED; the per-slice-memcmp infeasibility NUMBER graded INCONCLUSIVE, not claimed as measured) + the verify `1b6877c5…` (316 B) + the driver `90330acd…` + the wrapper `aff14dd5…`; **(2) the S6a restructure's confirmation** — the six-leg self-contained-round structure. **The wedge cause remains UNKNOWN: the rebuild removes both named candidates by construction (the ICIALLUIS-as-ISB defect; the inter-round live-remap state), neither proven — the next live round is the test. The round-count exposure stated honestly: 6 swap rounds (8 run_rounds incl. pre-arms) doubles the pops and PEM-writes against the UNEXPLAINED run-5 wedge class, which the ISB/S6a fixes do not remove. The power-cycle recovery is a model claim, not a hardware proof.** THE SIXTH SITTING IS ITS OWN TIER-3 GO — NOT licensed by these packages; its go string will be `OWNER-GO-T437-DRYRUN` on these exact pins, its own log a NEW file. Everything else unchanged: the tooling, the candidate `866dbd8d…` (your signature), the button card, the outcome table, the stop conditions, the recovery story.*
