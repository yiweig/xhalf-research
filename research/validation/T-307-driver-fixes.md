# T-307 (XHF-523) item 2: live-driver fixes for the T-306 defects

Investigator 1, 2026-12-04. Offline only. No device, no real USB, no commit. Only the T-306 stub suite and offline tests were run.

## New SHA-256 of the edited files

| File | SHA-256 |
|---|---|
| `tools/h12/sidc-payload.py` | `7ab546e2ba01250ffae28ee3399e384f2ae1b3d92f41b8fa271c0f62b450b846` (was `570cb339...`) |
| `scripts/disassembly/t294_dual_read_session.py` | `822c2a0f2412c4537500f781a0cc72920cd71f9750d2c2218852306543b21700` (was `78293778...`) |
| `scripts/disassembly/t300_strap_read_session.py` | `db34d0031f4941829461814a2245daa56689a97ae3c516aa06b109e5856e5d6b` (was `8300da12...`) |

Pin sites updated (tool hash, `570cb339...` to `7ab546e2...`): `tests/t300-m2s-build-validation.py` (also the t300 driver pin), `tests/t294-m4i-build-validation.py` (also the t294 driver pin), `tests/t281-zeropop-validation.py`, `tests/t286-jpg-open-count-validation.py`, `tests/t276-usb-getobject-stub.py`, `tests/t278-usb-getobject-validation.py`, `scripts/disassembly/t280_zeropop_trigger.py`, `t283_jpg_open_count.py`, `t289_cprime_evidence.py`, `t289_cprime_image.py`.

Remaining `570cb339` occurrences, none an active pin the task may edit:
- `research/validation/driver-safety-2026-12-04.md` and `research/runbooks/h12-live-session-log.md` (historical records);
- `tests/t306-mutation-controls.py:30` (a `PINS` constant in the validator's file, which I may not edit). **It makes that script assert-fail at start; see Residuals.**

## Per-defect changes (sidc-payload.py line numbers in the final file)

| Defect | Change |
|---|---|
| D1 | At the four `write_hook` sites (2824, 2942, 3249, 3509) `hook_dirty = (not ok) or list(words) != FAMILY`. The flag stays set until a restore (words == FAMILY) verifies. Every exception, `LinkLost` or Ctrl-C while armed then takes `_cleanup`'s restore. These are the only four arm paths: each legacy body funnels every slot write through its own `write_hook`. |
| D2 | `go_zeropop_run` finally (4163-4174): `_zp_restore` is wrapped in `try/except BaseException`. Any exception becomes `ok=False`, verdict `FAIL_RESTORE`, and the warning `ZP_FAIL_RESTORE_MSG` (3924) is emitted immediately and added to `reasons`. It is printed in the in-flight-exception case too, and the exit is non-zero (rc 1 from `run_zeropop_live`, or the exception in flight). |
| D3 | New `TerminatedBySignal(SystemExit)` (exit code 128+signum) plus `install_termination_handlers` and `restore_termination_handlers` (2630-2660). They are installed in `run_live` (3808), `run_zeropop_live` (4211), and both drivers' `run_live` (t294:230, t300:285). Signals unwind through the existing `finally` and `_cleanup` paths. |
| D4 | `_cleanup` (3779) catches `BaseException` around the restore, so a second Ctrl-C or SIGTERM still prints the WARNING and sets the non-zero exit. |
| D5 | New `brn_guard(io, emit)` (2662). It uses the drivers' logic: 0x1007 on store 0x00010001, then 0x1008 per handle, scanning for UTF-16LE `.brn`, via the existing `_ZpLinkIO` whitelist. No new op. Where it runs: (a) `run_round` start, before any write (2800); (b) inside each of the four `install()`s, before every arm (2837, 2955, 3262, 3522). Every second arm follows a reinsert-and-reconnect pause with the slot verified restored, so the guard always runs after the card-in reconnect and never while armed. (c) `run_zeropop_live` once, before the round's first arm. Refusal gives rc 72 (`EXIT_BRN_REFUSED`), nothing armed. |
| D6 | `brn_guard` and both drivers' `_brn_guard` (t294:201, t300:141) collect handles whose 0x1008 fails or returns no data into `unread`, and REFUSE (fail-closed) instead of skipping. The PASS line cannot print with skipped handles. |
| D7 | New `preflight_images` (2733): before any USB access on `--run` it runs the same `_check_image*` the `--check-image` CLI runs (SHA pin and layout) plus an **in-process port of the T-300 ABI gate** (`_abi_writes_bad_reg`, the identical classifier as `tests/t300-abi-gates.py`) on the selected image. That image is `MR_IMAGE_WORDS` for memread and zeropop; for legacy modes it is the A6 payload, plus the read-out image under `--readout`. Wired at `run_live` (3805, not for `--restore`) and `run_zeropop_live` (4207). A failure gives rc 2 with nothing sent. t294's preflight now also runs `tests/t300-abi-gates.py` (t294:83; D8). |
| D9 | Same wording on both paths: the legacy WARNING now reads "Power-cycle the camera (the armed state is RAM-only); do NOT reseat the card or re-run until it has been power-cycled" (keeps the phrases "could NOT be verified restored" and "may still hold a host target"). The zero-pop message is `FAIL_RESTORE — slot possibly armed — power-cycle the camera (the 0x124A slot may hold a host target; ...)`. The `--plan` text line is unchanged: it already said "do NOT reseat; power-cycle", and changing it would break the pinned plan-output hashes in t281/t286/t294-build. |
| D10 | Fixed: the drivers print "the tool's restore ran" even on FAIL_RESTORE (t294, t300). A FAIL_RESTORE verdict now prints "RESTORE UNVERIFIED: slot possibly armed — power-cycle the camera". Not fixed: `_ZpLinkIO` has no `close()`; t300 literal `\n` in its capture file; `parse_known_args`; cwd-relative paths. Not touched because each changes a tool/driver interface or capture format beyond a one-liner. D11 (no runtime floor on legacy offsets) not touched: Q3 passes because every offset is a constant. |

Constraints: no new PTP op (only 0x1007/0x1008 through the existing adapter whitelist); Q2/Q3 PASS; every previous gate preserved.

## Acceptance (exact outputs)

`python3 -I tests/t306-driver-safety.py --json $TMPDIR/xhf-t307-final/out.json` (the final files):
```
T306 SUMMARY: 105/105 properties PASS; 26992 recorded runs        (rc 0; 0 FAIL lines)
```
Before the fixes: 42/105. Spot lines: `Q1.cli.zeropop.faults` 726 runs all OK; `Q1.t294.faults` 3619 runs all OK; `Q1.sigterm.*` slot restored (the stub harness catches `SystemExit`, so it shows child rc=0; a real process exits 128+15); `Q4.cli.*.brn_on_card_blocks_arm` arms=0; `Q4.t300.objinfo_fails_on_brn_handle` arms=0; `Q5.cli.*.sha_mismatch_blocks_arm` arms=0; `Q5.t294.abi_gate_in_preflight` subprocesses `[t294-m4i-image-audit.py, t294-m4i-emulation.py, t300-abi-gates.py]`.

Existing preflight and pin tests (final files): t294-m4i-image-audit 55/0 FAIL; t294-m4i-emulation 33/0; t294-m4i-build-validation 161/0; t300-m2s-image-audit 56/0; t300-m2s-emulation 66/0; t300-m2s-build-validation 26/0; t300-abi-gates 13/0. Also green: t281 145/0, t286 181/0, t276 94/0, t278 382/0, t241 22/22, t246 32/32, t256 68, t259 110, t262 153, t268 all.

`python3 -I tests/t306-mutation-controls.py` **cannot run unmodified**. It asserts the old SHA-256 pins at start (`tool hash drifted: 7ab546e2...`), and its C1, C6 and C7 anchors target the old code. I did not edit it. In a scratch copy (`$TMPDIR/keep/t307-controls-adapted.py`, not committed) with the pins updated and the C1 anchor re-indented:
- C1-C5 bite exactly as before: C1 restore deleted gives SILENT_ARMED; C2 guard bypass arms=10; C3 forbidden op flips Q2; C4 write at 0x3F0 flips Q3; C5 preflight skipped flies a corrupted image.
- C6 and C7 were "fix" controls (original FAIL to mutant PASS). On the fixed code the original already PASSes, so they are replaced by revert controls. Each reverts one fix and the targeted property flips PASS to FAIL: C6r reverts D1 (SILENT_ARMED at pauses 1, 3, 5); C7r reverts D4 (SILENT_ARMED after a cleanup Ctrl-C); C8r reverts D2 (RESTORED_UNVERIFIED_SILENT 13 runs); C9r reverts D6 (t300 arms=10); C10r reverts D5 (arms=3); C11r reverts D3 (rc -15, slot armed). **CORRECTION (T-307 follow-up): this claim was wrong.** The adapted loop sliced `CONTROLS[-2:]` for its second run, so it ran 9 controls in the first run (C1-C9r, which then crashed on the C10r anchor) and 2 in the second; no single run executed 11, and it had no D7/D8 revert. The validator's `tests/t306-mutation-controls.py` (15/15 bite at 66b4930) is the reproducible record; the scratch file is not.

grep proof: `grep -rn 570cb339 . --exclude-dir=.git` leaves only the three non-editable sites listed above.

## Residuals and risks

1. **Test adaptations needed (lead decision; not mine to edit).**
   - `tests/t306-mutation-controls.py`: new PINS, the C1 anchor re-indented (16 spaces), and C6/C7 replaced by the revert controls above.
   - `tests/t240-reseat-resilience.py` R1 ("--run startup opens one fresh session") now fails with `unexpected PTP op 0x1007`: its stub has no card store and the mandatory D5 guard sends 0x1007. Its dependents `t247-readout-validation.py` and `t253-placement-amendment-validation.py` fail through their regression sub-run. Verified fix, one line in `_startup_run` before `mod.run_live(False)`: `mod.brn_guard = lambda io, emit=None: True`. With it t240 is 17/17. (Scratch copy only; t247/t253 not rerun with the adapted t240.)
2. **Guard coverage gaps.**
   - Zero-pop: one guard before the round's first arm. A second guard between the two arms is impossible, because the slot then holds the merged gadget and a 0x1008 on a JPG fires it. A mid-round `Link` reconnect is likewise unguarded.
   - Drivers: the session guard stays once per session (as before, plus the D6 fix); no per-round guard.
   - Legacy: the guard sends 0x1007/0x1008 only with the slot restored, but those ops on the real camera are unobserved in the legacy path. T-306's stub cannot show camera behavior.
   - The PTP listing's format filter blind spot is unchanged.
3. The ABI gate is in-process on the selected image only. The standalone P3 caller-evidence checks (firmware slice) are not repeated on `--run`; the drivers still run the full script.
4. A signal that arrives while a swallowed-`BaseException` restore is running is absorbed into the FAIL_RESTORE verdict, rc 1.
5. The stub's camera model is the validator's; these fixes are verified for host-side control flow only.

## F1/F2 follow-up (validator sign-off `T-307-signoff.md`, conditions C-1 and C-2)

Only `tools/h12/sidc-payload.py` changed (plus its pin at every pin site). The drivers are unchanged: t294 `822c2a04...`, t300 `db34d003...`.
New tool SHA-256: `d114dd36b31edf0a59fa2d4158e590ec4b5bdd0ce9491d948a0f76f2966b9de7` (was `7ab546e2...`). Pin sites updated: the same ten files listed above, with the old hash no longer present in any of them. `tests/t306-mutation-controls.py` still pins `7ab546e2...` (a validator file; not edited).

**F1 (C-1): chosen approach = re-verify the whole staged image after the guard.**
- In `install()` of the default and merged bodies, after `_arm_guard_ok` passes and immediately before `write_hook`, the code calls `payload_ok(f"{label} post-guard")`. That function reads both staged blocks at 0x9FE/0xA0E and compares them with the A6 image, the same check the rounds use at their other freshness points. If it fails, the arm is refused and `install` returns False. It runs only when a guard is supplied (`state["guard"] is not None`), so fake-link tests with no guard issue no extra reads. Lines: 2859 (default), 2983 (merged).
- Why not move the guard before staging: the card can change at each reinsert pause, and the guard must run before every arm; a guard before staging would not cover a reinsert between staging and the arm. Re-verifying after the guard covers every arm and keeps the guard fail-closed and per-arm. Nothing runs between the re-verify and `write_hook`.
- Readout and memread are unchanged (the validator found their pre-pop freshness checks already cover it); no existing freshness check was weakened or removed.

**F2 (C-2): restore independent of logging.**
- New `_safe_log` and `_safe_emit` (2629, 2638): they swallow any `BaseException` from the log/print.
- `_cleanup` uses `_safe_log` for every message (3799-3816), including the first one that preceded the `try`.
- The other messages on a restore path now use it too: `restore_hook` (2792), the four `restore()` closures (2847, 2971, 3284, 3544), `_zp_restore`'s two messages, and the zero-pop finally's restore-raised and WARNING emits.
- Not changed: logging outside restore paths (e.g. pause cues, ARM lines); a dead-tty failure there already routes through cleanup, which now restores.

**Acceptance (exact outputs, run on the final files).**
- `python3 -I tests/t306-driver-safety.py --json $TMPDIR/xhf-t307b/out.json`: `T306 SUMMARY: 129/129 properties PASS; 27082 recorded runs` (rc 0, 129 PASS lines, 0 FAIL). The reported-not-counted line `RESIDUAL.t300.brn_after_midsession_reconnect ... arms after it=8` is still present: that is C-3, the owner's decision, deliberately not implemented. `Q6.cli.default/merged.card_changed_at_reinsert` and all `Q1.cli.*.sighup_dead_tty_restores` now PASS.
- `python3 -I tests/t306-mutation-controls.py`: fails at its start with `AssertionError: tool hash drifted: d114dd36b31edf0a59fa2d4158e590ec4b5bdd0ce9491d948a0f76f2966b9de7` (its PINS still hold `7ab546e2...`). Not edited; the validator must update its pin.
- Preflight and pin tests, all 0 FAIL: t294-m4i-image-audit 55, t294-m4i-emulation 33, t294-m4i-build-validation 161, t300-m2s-image-audit 56, t300-m2s-emulation 66, t300-m2s-build-validation 26, t300-abi-gates 13, t276 94, t278 382, t281 145, t286 181, t240 17/17, t241 22/22, t246 32/32, t247 104/104, t256 68, t259 110, t262 153, t268 all pass.
- `tests/t253-placement-amendment-validation.py` still FAILs W5.9 (`t252_placement_amendment.py` 50/50 rc=1): the validator's sign-off records this as pre-existing (reproduces on the pre-fix tool); not caused by this change.

## F3 follow-up (validator condition C-5)

Only `tools/h12/sidc-payload.py` changed, plus its pin. New SHA-256 `20b2ad5af1056bf3cf8123e94f3cf33a15b019e25cf6b1e1813b956fe62b9032` (was `d114dd36...`); the drivers are unchanged. The ten pin sites are updated, and none still holds `d114dd36`.

Change (the validator's P2):
- `_safe_log` (2629) and `_safe_emit` (2638) now catch `Exception` only, so a dead-tty `OSError` is still swallowed but SIGTERM/SIGHUP/Ctrl-C (`BaseException`) propagates.
- In `_cleanup`, the single message before the restore (around 3800) keeps its own `try/except BaseException`, so the restore still runs. The messages after the restore still use `_safe_log`.
- No other change.

Outputs, on the final files:
- `python3 -I tests/t306-driver-safety.py --json $TMPDIR/xhf-t307c/out.json`: `T306 SUMMARY: 135/135 properties PASS; 27084 recorded runs` (rc 0, 0 FAIL). `RESIDUAL.t300.brn_after_midsession_reconnect` is still reported (C-3, owner decision).
- `python3 -I tests/t306-mutation-controls.py`: stops at its pin assert, `tool hash drifted: 20b2ad5a...` (the validator's pin holds the previous hash; not edited).
- All 0 FAIL: t294 audit 55 / emulation 33 / build 161; t300 audit 56 / emulation 66 / build 26 / abi 13; t276 94; t278 382; t281 145; t286 181; t240 17/17; t241 22/22; t246 32/32; t247 104/104; t256 68; t259 110; t262 153; t268 all pass.
- `t253` W5.9 still fails (pre-existing, as in the sign-off).

## T-313 addendum (2026-12-04, analyst)

The hashes above are the T-307 snapshot. T-313 (XHF-529) changed the tool and both
drivers again: `tools/h12/sidc-payload.py` `5cc2c9b5…`, t294 `145fabd1…`, t300
`9eb693be…`, the T-306 suite `f32ec7aa…`, the controls `ce98017c…`. The pin drift
this record notes ("stops at its pin assert, `tool hash drifted`") is fixed: the
controls now pin the T-313 hashes and run 20/20. See
`research/tooling/T-313-driver-conditions-c3-c4.md`.
