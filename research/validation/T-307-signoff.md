# T-307 (XHF-523) sign-off: driver fixes D1–D8

Validator: the T-306 validator, resumed. The fixes are the analyst's uncommitted work.
Method: offline and USB stub only. The USB poison was planted in every run, and `CTRL.usb_poison_bites` and `CTRL.real_PtpUsb_cannot_open` PASSed. No device and no network were used. Mutated copies were made only under `$TMPDIR/xhf-t306-*`, and they were removed afterwards. HEAD is 0c2ea1a.

## Verdict: SIGN-OFF WITH CONDITIONS

Fixes D1–D8 are effective, and each one has a revert control that bites (15/15 controls).
The original 105 T-306 properties all PASS, and Q2/Q3 still hold.
However, the review found two new defects, F1 and F2, that apply to **legacy CLI `--run`** rounds. They do not apply to the t294/t300 drivers or to the CLI zero-pop rounds.

The conditions:

| # | Scope | Condition | Grade |
|---|---|---|---|
| C-1 (F1) | Legacy layout-A `--run` (default, merged) | Re-verify the whole staged image **after** the `.brn` guard and before `write_hook`. Alternatively, run the guard before staging. If neither fix is made, the owner must attest that the card holds no file with a name of 72 or more characters. | Needs a fix before a live legacy default/merged round |
| C-2 (F2) | Legacy `--run` (all non-zero-pop modes) | `_cleanup` must attempt the restore even if logging raises. The fix is control P1: wrap the first `log()` at line 3771 in `try/except BaseException`. Making `log()` itself tolerate `OSError` would be more robust. The owner may instead accept running under tmux/screen/nohup. | Needs a fix before a live legacy round, or an owner decision |
| C-3 (risk a) | Zero-pop and drivers | Re-run `brn_guard` after any `link.reconnect`. Otherwise, the owner must attest that the card is not touched during an unattended run. | Owner decision |
| C-4 | Any **new** hook image | The ABI classifier is too narrow to protect a new image (see (c)). Widen it or back it with an independent decoder before a new image is pinned. | Not blocking for the pinned images |

The drivers t294/t300 and the CLI zero-pop modes are **SIGN-OFF**. They use layout B, guard before staging, and restore before logging.
In t300, F2's scenario PASSes: `Q1.t300.sighup_dead_tty_restores` and `Q1.cli.zeropop.sighup_dead_tty_restores`.

## Files under review (SHA-256)

- tools/h12/sidc-payload.py 7ab546e2ba01250ffae28ee3399e384f2ae1b3d92f41b8fa271c0f62b450b846
- scripts/disassembly/t294_dual_read_session.py 822c2a0f2412c4537500f781a0cc72920cd71f9750d2c2218852306543b21700
- scripts/disassembly/t300_strap_read_session.py db34d0031f4941829461814a2245daa56689a97ae3c516aa06b109e5856e5d6b

These three hashes were re-verified unchanged after every control run.

## Files I changed (SHA-256)

| File | SHA-256 | Change |
|---|---|---|
| tests/t306-driver-safety.py | 3b3e15e514793bb351324b77c1284b376c94c32d7eb361005a10b1b92264db28 | Adds a Q6 long-name model, a SIGHUP+dead-tty property, a `RESIDUAL.*` (reported, not counted), a `setup=` hook, and the child's real exit code (128+15) |
| tests/t306-mutation-controls.py | dd4206b2ccae83b2c9f347ea547fd33450876fcb517705f4f8e4be75cd9d4514 | New pins, C1–C5 kept, R1–R8 revert controls, P1 positive control, `--only` |
| tests/t240-reseat-resilience.py | ccf5afb9807d0b07e91dce6b615989964693b5e657f6e2a211660fcbad288607 | +8 lines in `_startup_run` only |
| research/validation/T-307-signoff.md | (this file) | |

## Outputs

### Full suite

`python3 -I tests/t306-driver-safety.py --json …`:

```
T306 SUMMARY: 123/129 properties PASS; 27016 recorded runs
```

- All 105 original T-306 properties PASS, including every `Q1.*.faults` sweep. Examples: default 440, readout 2079, memread* 2409 each, zeropop* 726 each, t294 3619 and t300 3707 injected runs, all OK.
- The 6 FAILs are all new T-307 properties:

```
FAIL  Q6.cli.default.card_changed_at_reinsert  -- long-named JPG appears at pause 4; rc=0; arms=3; hook fired into non-host bytes at ['0x40e4e900']
FAIL  Q6.cli.merged.card_changed_at_reinsert   -- long-named JPG appears at pause 2; rc=43; arms=2; hook fired into non-host bytes at ['0x40e4e900']
FAIL  Q1.cli.{default,merged,readout,memread-b}.sighup_dead_tty_restores -- exc=OSError: [Errno 5] (hung-up tty); slot armed at end=True
RESIDUAL  RESIDUAL.t300.brn_after_midsession_reconnect -- disconnect+card change at seq 432; reconnects=1; arms after it=8
```

All other Q6 properties PASS: 12 CLI modes with a long-named JPG present from the start, `Q6.t294`/`Q6.t300`, and `card_changed_at_reinsert` for readout and memread.

### Mutation controls

`python3 -I tests/t306-mutation-controls.py`, rc 0:

```
BITES C1 delete the zero-pop restore call: Q1.cli.zeropop.clean, Q1.t300.clean PASS -> FAIL (SILENT_ARMED)
BITES C2 bypass the t300 .brn guard: Q4.t300.brn_listed PASS -> FAIL (arms=10)
BITES C3 send 0x1025 at every OpenSession: Q2.op_stream.no_0x1021_0x1026 PASS -> FAIL
BITES C4 write into 0x3F0: Q3.op_stream.no_write_below_0x400 PASS -> FAIL
BITES C5 skip the t294 preflight: Q5.t294.sha_mismatch_refused_before_usb PASS -> FAIL
BITES R1 REVERT D1: Q1.cli.{default,merged}.ctrl_c_at_pause PASS -> FAIL (SILENT_ARMED)
BITES R2 REVERT D2: Q1.cli.zeropop.faults PASS -> FAIL (RESTORED_UNVERIFIED_SILENT x10)
BITES R3 REVERT D3: Q1.sigterm.cli.{default,memread-b} PASS -> FAIL (child rc=-15, armed, no warning)
BITES R4 REVERT D4: Q1.cli.{default,merged}.ctrl_c_at_pause_then_in_cleanup PASS -> FAIL
BITES R5 REVERT D5: Q4.cli.{default,merged,zeropop}.brn_on_card_blocks_arm PASS -> FAIL
BITES R6a/R6b REVERT D6 (t300/t294): Q4.*.objinfo_fails_on_brn_handle PASS -> FAIL
BITES R7 REVERT D7: Q5.cli.{default,readout,memread,zeropop}.sha_mismatch_blocks_arm PASS -> FAIL
BITES R8 REVERT D8: Q5.t294.abi_gate_in_preflight PASS -> FAIL
BITES P1 POSITIVE (proposed F2 fix): Q1.cli.{default,merged,readout,memread-b}.sighup_dead_tty_restores FAIL -> PASS
T306 CONTROLS: 15/15 bite; originals unchanged (SHA-256 re-verified); scratch removed=True
```

C4's anchor now occurs twice in the fixed tool. The assertion caught this, and both sites are now mutated. D9 (the wording change) has no revert control because no property asserts wording.

### The analyst's proposal was not adopted

The file is `$TMPDIR/keep/t307-controls-adapted.py`. Its loop iterates `CONTROLS[-2:]`, so it runs only the last 2 of 11 controls while printing `bites/len(CONTROLS)`. As written, it cannot print "11/11": it prints at most 2/11 and returns rc 1. It also has no D7 or D8 revert. The "11/11" claim in `T-307-driver-fixes.md` is therefore not reproducible from that file.

### t240, t247, t253

- **t240.** I judged the analyst's guard stub a legitimate scoping. R1 tests session and reopen counting, and the guard is tested with a card store in t306 `Q4.cli.*`. A bare `lambda: True`, however, would hide a `run_live` that stops guarding. I therefore made the stub count its calls and asserted 4 calls: the round start plus 3 arms.
  - Control: on a copy with the per-arm guard removed, R1 FAILs with "expected 4 guard calls … got 1". The copy was then removed.
  - Results: t240 is 17/17 PASS, rc 0, and t247 is 104/104 PASS, rc 0.
- **t253.** It is 54/56, rc 1. The two failing checks are W5.5 and W5.9, and both come from the `t252_placement_amendment.py` W5.9 mutation (rc 0, expected 115).
  - This is **pre-existing and not caused by T-307**. It reproduces identically on a `git archive HEAD` export with the pre-fix tool 570cb339.
  - Likely cause: the mutation pokes `MR_CODE_SPAN/BLOCKS`, but the round now reads `MR_IMAGE_SPAN/BLOCKS`.
  - This is outside my write grant (`scripts/disassembly`). It is reported to the lead and not fixed.

### Preflight and pin tests

All rc 0:

- t294-m4i-image-audit: 55
- t294-m4i-emulation: 33
- t294-m4i-build-validation: 161
- t300-m2s-image-audit: 56
- t300-m2s-emulation: 66
- t300-m2s-build-validation: 26
- t300-abi-gates: 13
- t276: 94
- t278: 382
- t281: 145
- t286: 181

Every test had 0 FAIL.

### The 570cb339 pin

`grep -rn 570cb339 --include='*.py' .`, excluding `research/audits/`, finds no hits. The old hash remains only in historical text: the runbook log, `T-307-driver-fixes.md` and `driver-safety-2026-12-04.md`. No active pin remains.

### Diff review

- **No new PTP op.** The only ops on added lines are 0x1007 and 0x1008, both already on the Q2 whitelist. `Q2.op_stream.*` and `Q3.*` PASS over 27,016 runs.
- **No gate weakened.** Every removed line is a refactor. The `if memread:` branch became an `elif` after the guard. The zero-pop reason text moved into `ZP_FAIL_RESTORE_MSG` and is now also emitted. `hits = []` was replaced by `hits`+`unread`.
- **The in-process ABI classifier `_abi_writes_bad_reg` is equivalent to the standing gate's `writes_bad_reg` in `tests/t300-abi-gates.py`.** Over 2,032,768 words, 2,000,000 random and the rest directed, there were 0 disagreements.

## New defects found

### F1: layout-A time-of-check/time-of-use, introduced by D5's placement (modelled)

**Mechanism.** `install()` runs `brn_guard` immediately before `write_hook`, which is after the staged image was verified.
- The guard sends 0x1008 to every handle.
- Per T-252 W1.8/W1.9 and T-255, the host-path exFAT open copies the object's long name with an unbounded strcpy into object 0's buffer [0x40E4E8B8, 0x40E4EAB8).
- That buffer contains layout-A code at 0x40E4E900, which a name of 72 or more characters reaches.

**Result in the stub model.** A 100-character JPG name appears at the last reinsert, and the hook then fires into clobbered code at 0x40E4E900.
- This happens in the default round (rc 0, so the clobber is not detected) and in the merged round.
- The pre-fix tool (570cb339) PASSes the same scenario, so this is a regression introduced by the fix.
- readout and memread PASS, because their pre-pop freshness check covers the first block and the strcpy is contiguous from the buffer start.
- If the long name is present from the start, the default and merged rounds abort fail-safe on a later verify (rc 40 and rc 22). That costs liveness only, not safety.

**Limits of the model.**
- It is a model of T-255, not a capture.
- It assumes 0x1008 triggers the copy for JPG objects only.
- It does not model camera-side enumeration.

**Mitigation.** Camera-written 8.3 names cannot reach the code. Owner attestation that the card holds only 8.3 names closes the gap until fix C-1 is in.

### F2: SIGHUP with a dead terminal leaves a legacy slot armed and silent

**Mechanism.** In `_cleanup`, the first statement inside `if hook_dirty` is a `log()` call at line 3771, before the `try`. On SIGHUP the terminal is gone, so the print raises `OSError` (EIO). The exception escapes, and **the restore is never attempted**.

**Result.**
- The slot is left armed, and no warning is shown, because no terminal remains.
- This is pre-existing (the old tool also FAILs), but D3 added SIGHUP handling precisely for this scenario, and the fix does not achieve it here.
- Zero-pop and the drivers restore before they log, and they PASS.

**Fix.** Control P1 proves that the one-line fix described in C-2 works.

## Rulings on the residual risks (owner wording: "the .brn guard on every --run path", "fails closed", "before any arm")

**(a) Zero-pop is guarded once, before its first arm, and a mid-round reconnect is unguarded. Ruling: owner decision (C-3).**
- Each `--run` path is guarded before any arm, which meets the letter of the requirement.
- `RESIDUAL.t300.brn_after_midsession_reconnect` shows that a `.brn` added behind a reconnect is followed by 8 more arms. The same holds for t294, which guards once for 49 rounds.
- A card change needs a physical action during a run without owner pauses.
- Re-guarding after every reconnect is cheap and would close this. Legacy rounds already re-guard before every arm.

**(b) The legacy path now sends 0x1007/0x1008 while the slot is restored, which is new live behavior. Ruling: needs a fix before a live legacy default/merged round (C-1).**
- The ops themselves are read-only and have been used live in the t294/t300 rounds.
- The new hazard is their timing relative to staged layout-A code (F1).
- For readout and memread (protected by freshness) and for layout-B modes, this is acceptable.

**(c) The ABI gate runs in-process, on the selected image only. Ruling: acceptable for the currently pinned images. Condition C-4 applies to any new image.**
- Only the selected image can be armed, and the classifier equals the standing gate (0 disagreements).
- Negative controls, however, show that **the shared classifier (from T-300) misses most classes of writes to callee-saved registers**. Missed: `mov r4,#1`, `add r4,r4,#1`, `sub sp,sp,#8`, `sub r6,r0,r1`, `pop`, `push`, `mul`, `ldrh`, `bl`, `and r7,r0,#imm`. Its "immediate DP" mask matches only ORR, and its "register DP" mask matches only ADD.
- A capstone 5.0.7 scan of every pinned image found that each callee-saved write the gate misses lies in a literal-pool tail or in the m2s table island (data words). So nothing is hidden today, and the SHA pins plus the emulation tests carry the real protection.

**(d) A signal during the restore is absorbed into FAIL_RESTORE with rc 1. Ruling: acceptable.**
- The warning, "slot possibly armed — power-cycle", is emitted, and the exit code is non-zero.
- This is fail-closed and loud.
- The related legacy dead-terminal case is F2, which is not acceptable (C-2).

## Not fixed and not blocking

The following are as listed by the analyst, and I confirm they are not blocking:

- `_ZpLinkIO.close`
- the t300 literal `\n`
- `parse_known_args`
- D11
- cwd-relative preflight paths, which fail closed: a missing test makes the subprocess return non-zero, and the run is refused (Q5 `gate_subprocess_failure_refused_before_usb`)

## What turns each condition into a PASS

- **C-1:** after the fix, `Q6.cli.{default,merged}.card_changed_at_reinsert` PASS. A fix would ideally be confirmed on hardware, with a long-named file and a camera-side open, but only after an owner decision.
- **C-2:** after the fix, `Q1.cli.*.sighup_dead_tty_restores` PASS (P1 already shows this on a copy).
- **C-3:** after a re-guard on reconnect, `RESIDUAL.t300.brn_after_midsession_reconnect` shows 0 arms after the change.
- **C-4:** a widened classifier flags the 10 missed encodings above and still passes the pinned images.

## F1/F2 re-check (2026-12-04)

The analyst's F1/F2 follow-up is uncommitted on top of 66b4930. HEAD is now 9295561, a later T-309 commit that does not touch the tool.

The files under review:

| File | SHA-256 | Change since 66b4930 |
|---|---|---|
| tools/h12/sidc-payload.py | d114dd36b31edf0a59fa2d4158e590ec4b5bdd0ce9491d948a0f76f2966b9de7 | Changed |
| t294 | 822c2a0f…1700 | Unchanged |
| t300 | db34d003…6b | Unchanged |

The tool diff against 66b4930 contains only three things:
- the `_safe_log` and `_safe_emit` helpers;
- 14 `log`/`emit` → `_safe_*` swaps on restore paths;
- two post-guard `payload_ok(... post-guard)` re-verifies, in the default and merged `install()`.

Method: offline, with the USB poison planted. Mutated copies were made only under `$TMPDIR/xhf-t306-*`, and all of them were removed.

### F1: PASS

- **The property now holds.** `Q6.cli.default.card_changed_at_reinsert` PASSes: the round aborts with rc 51 after 2 arms, and the hook never fires into code that differs from the host's bytes. `Q6.cli.merged.card_changed_at_reinsert` PASSes with rc 41.
- **The revert control bites.** R9 removes both re-verifies, and both properties go from PASS to FAIL (default rc 0, hook fires into code at 0x40e4e900).
- **The condition "only when a guard is supplied" cannot be bypassed on any `--run` path:**
  - `run_round` has exactly one caller in the tool: `run_live` at line 3855.
  - That call always passes `guard=lambda: brn_guard(...)`, which is never None.
  - `state["guard"]` is assigned once, at line 2813, and never reassigned.
  - `--restore` without `--run` makes no arm.
  - `--run --restore` gives `restore_only=False`, so the round runs with the guard.
  - The t294/t300 drivers never call `run_round`; they use zero-pop, which runs in layout B.
- **The condition is logically tight.** The guard is the only thing that sends 0x1008 between the verify and the arm. `guard is None` therefore means no 0x1008 was sent, so there is nothing to re-verify.
- **One test-only direct caller exists.** `tests/t240` calls `run_round` without a guard. That path is test-only, and its run has no host-driven 0x1008.
- **Readout and memread installs were not changed, and that is acceptable.** They still rely on their pre-pop first-block freshness check, which catches any contiguous strcpy reach. `Q6.cli.{readout,memread}.card_changed_at_reinsert` PASS.
- **Model caveats are as in the main section.**

### F2: PASS

- **The property now holds.** `Q1.cli.{default,merged,readout,memread-b}.sighup_dead_tty_restores` all PASS.
- **The revert control bites.** R10 restores the plain `log(msg)` and `emit(msg)` bodies, and all 4 properties go from PASS to FAIL.
- **P1 is retired.** Its anchor no longer exists, and R10 supersedes it.

### Can `_safe_log` swallowing BaseException hide anything? One new defect, F3

I added Q7 to the suite. In Q7, a stub terminal raises a chosen exception from exactly one print.

**Safety holds in both cases tested.**
- A SIGTERM (`TerminatedBySignal`) raised from a mid-round `restore()` PASS print does not leave the slot armed. `Q7.cli.{default,merged}.signal_in_restore_log_no_silent_arm` PASS.
- A second Ctrl-C raised from the cleanup WARNING print, after a restore that failed on a dead link, does not turn the exit into rc 0. The first `KeyboardInterrupt` still propagates, giving a non-zero exit. `Q7.cli.*.ki_on_fail_restore_warning_keeps_nonzero_exit` PASS.

**No restore is skipped and no FAIL_RESTORE exit is suppressed:**
- In every `_safe_*` site, the restore write and read-back happen before the swallowed print. The one exception is the first `_cleanup` message, where swallowing is what we want, because the restore must still run.
- `rc = EXIT_CLEANUP_FAILED` and `res["verdict"] = "FAIL_RESTORE"` are assigned after, or independently of, the swallowed print.

**F3 is a regression introduced by the F2 fix: a termination request can be lost.**
- When the signal lands in a mid-round `restore()` print, the exception is swallowed. The round continues, arms again (2 more arms in default, 1 in merged) and exits rc 0. `Q7.cli.{default,merged}.signal_in_restore_log_honoured` FAIL.
- On the pre-follow-up tool (7ab546e2), the same scenario exits through `TerminatedBySignal` 143 with 0 further arms.
- The `restore()` closures run in the normal round flow, at 15 call sites.
- **Consequence.** A supervisor's SIGTERM, or an owner's Ctrl-C, that lands during one print is silently ignored, and the tool re-arms. If the supervisor then escalates to SIGKILL while the slot is armed, the slot is left armed with no message.
- The window is narrow: one `log()` call.

**Proposed fix, proven by positive control P2.**
- `_safe_log` and `_safe_emit` catch only `Exception`. The EIO from a dead terminal is an `OSError`, so it is still caught.
- The single pre-restore message in `_cleanup` keeps a `try/except BaseException`.
- With P2 applied, `Q7.*.signal_in_restore_log_honoured` go from FAIL to PASS. On the same copy, `--only q1,q6,q7 --no-sweep` gives 68/68 PASS: F2's SIGHUP properties, D4's second-Ctrl-C properties and Q7's safety properties all stay green.
- Why this is safe: a KeyboardInterrupt or SystemExit escaping from a log placed *after* a verified restore is harmless. `hook_dirty` is already False, so `_cleanup` exits cleanly with the signal's exit code.

### Outputs

**Full suite:** `python3 -I tests/t306-driver-safety.py --json …`, rc 1
```
T306 SUMMARY: 133/135 properties PASS; 27084 recorded runs
FAIL  Q7.cli.default.signal_in_restore_log_honoured  -- exc=None rc=0; arms after it=2
FAIL  Q7.cli.merged.signal_in_restore_log_honoured   -- exc=None rc=0; arms after it=1
RESIDUAL  RESIDUAL.t300.brn_after_midsession_reconnect  -- arms after it=8   (C-3, unchanged)
```
- All 105 T-306 properties, the 24 T-307 properties (Q6 and SIGHUP) and the 4 other Q7 properties PASS.
- Q2 and Q3 hold over 27,084 runs: no op in 0x1021–0x1026, no op off the whitelist, no write below 0x400, and only modes 0 and 1. The adapters refuse 14/14 forbidden ops and 4/4 forbidden offsets.

**Controls:** `python3 -I tests/t306-mutation-controls.py`, rc 0
```
T306 CONTROLS: 17/17 bite; originals unchanged (SHA-256 re-verified); scratch removed=True
```
- C1–C5 and R1–R8 bite as before.
- R9 (F1 revert) bites: PASS → FAIL.
- R10 (F2 revert) bites: PASS → FAIL.
- P2 (F3 fix) bites: FAIL → PASS.

**Preflight and pin tests:** all rc 0 with 0 FAIL.
- t294-m4i image-audit 55, emulation 33, build-validation 161
- t300-m2s image-audit 56, emulation 66, build-validation 26
- t300-abi-gates 13
- t276 94, t278 382, t281 145, t286 181

**Round tests:**
- t240 17/17 and t247 104/104.
- t253 is 54/56, unchanged. Both failing checks come from the t252 W5.9 mutation, which predates T-307 and reproduces at 570cb339.

**Pins:** `grep -rn 7ab546e2 --include='*.py' .` finds no active pin.

### Files changed in this re-check

| File | SHA-256 | Change |
|---|---|---|
| tests/t306-driver-safety.py | 4055c4cab03a73f22d4a440873e566ccf953ef11a84946e29bf509a0f51c3942 | Q7: `TTY.raise_once`, `_run_with_tty` |
| tests/t306-mutation-controls.py | df06c08ec22b4b5437a5b59360de936b5317d2cbb269b4391bd51315a8d5beff | Pin d114dd36; R9, R10, P2; P1 retired |
| tests/t240-reseat-resilience.py | ccf5afb9807d0b07e91dce6b615989964693b5e657f6e2a211660fcbad288607 | Unchanged since the sign-off |

### Final verdict: SIGN-OFF WITH CONDITIONS

| # | Condition | Grade |
|---|---|---|
| C-1 (F1) | — | **Closed (PASS)** |
| C-2 (F2) | — | **Closed (PASS)** |
| C-5 (F3, new) | Narrow `_safe_log` and `_safe_emit` to `except Exception`, and keep `BaseException` only around `_cleanup`'s pre-restore message (proven by P2). The owner may instead accept that a signal landing during one restore-path print is ignored for legacy `--run`. | Fix before a live legacy round, or owner decision |
| C-3 | Re-guard after a reconnect, or the owner attests the card is untouched during unattended runs. | Owner decision, carried unchanged |
| C-4 | Widen the ABI classifier before any new image is pinned. | Owner decision, carried unchanged; not blocking for pinned images |

The t294/t300 drivers and the CLI zero-pop modes remain signed off. F3 does not affect their safety: in zero-pop, `_safe_emit` runs only in the final `finally`, after the restore, so a swallowed signal there only changes the exit code of a run that is already ending.

## F3 re-check (2026-12-04)

The tool is now 20b2ad5af1056bf3cf8123e94f3cf33a15b019e25cf6b1e1813b956fe62b9032. The change is uncommitted on top of c207064. The t294 (822c2a0f…1700) and t300 (db34d003…6b) drivers are unchanged.

Method: offline, with the USB poison planted. Mutated copies were made only under `$TMPDIR/xhf-t306-*`, and all were removed.

### Scope of the diff: confirmed

`git diff c207064 -- tools/h12/sidc-payload.py` contains exactly the P2 narrowing:
- `_safe_log` (line 2629) and `_safe_emit` (line 2639) now catch `Exception` instead of `BaseException`. The `_safe_log` docstring was updated to match.
- The single pre-restore message in `_cleanup` (line 3800) is now a bare `log()` wrapped in its own `try/except BaseException`.

Every other change against c207064 is a pin swap from d114dd36… to 20b2ad5a… at the ten sites:
- t280, t283 and t289 ×2;
- t276, t278, t281 and t286;
- t294-m4i-build-validation (two pins);
- t300-m2s-build-validation.

I normalised both hashes in the diff and found no non-pin line. A grep finds no stale `d114dd36` in any `.py` file.

### F3: PASS

`Q7.cli.{default,merged}.signal_in_restore_log_honoured` now PASS. A SIGTERM raised from a mid-round `restore()` print ends the run through `TerminatedBySignal` 143, with 0 further arms.

Revert controls:
- **R11** reverts the helpers to `BaseException`. Both properties go from PASS to FAIL: the round ends rc 0 with arms after the signal.
- **R12** reverts the other half of F3: the pre-restore cleanup message catches only `Exception`. It is checked against a new property, `Q7.cli.{default,merged}.ki_in_prerestore_log_still_restores`, in which a second Ctrl-C is raised from that print. Both go from PASS to FAIL, because the restore never runs and the slot stays armed. This proves the carve-out is necessary.
- **P2 is retired.** R11 and R12 replace it.

### A defect in my own control R10, found and fixed

- **The defect.** After F3, the original R10 (revert F2: the helpers' bodies become plain `log` and `emit`) no longer bit: 17/18. The critical pre-restore message is no longer a `_safe_log` call; F3's carve-out guards it separately. A revert of only the helpers therefore left the restore protected.
- **The fix.** R10 now also turns that message back into a bare `log()`, which is the pre-F2 code. All 4 SIGHUP properties then go from PASS to FAIL.
- **Why this is not a tool defect.** The tool is correct here: F2's protection for the critical message now lives in the F3 carve-out.

### Outputs

**Full suite:** `python3 -I tests/t306-driver-safety.py --json …`, rc 0
```
T306 SUMMARY: 137/137 properties PASS; 27084 recorded runs
RESIDUAL  RESIDUAL.t300.brn_after_midsession_reconnect  -- arms after it=8   (C-3, unchanged; not counted)
```

**F2 still holds.** `Q1.cli.{default,merged,readout,memread-b,zeropop}.sighup_dead_tty_restores` and `Q1.t300.sighup_dead_tty_restores` all PASS. Each exits through `TerminatedBySignal` 129 with the slot restored and verified.

**Q7 safety still holds.** These all PASS:
- `signal_in_restore_log_no_silent_arm`
- `ki_on_fail_restore_warning_keeps_nonzero_exit`
- `ki_in_prerestore_log_still_restores`

**D4 still holds.** `Q1.cli.*.ctrl_c_at_pause_then_in_cleanup` PASS in all 9 legacy modes, with no violations.

**Q2 and Q3 still hold** over 27,084 runs:
- no op in 0x1021–0x1026, and no op off the whitelist;
- no write below 0x400, and only modes 0 and 1;
- the adapters refuse 14/14 forbidden ops and 4/4 forbidden offsets.

**Controls:** `python3 -I tests/t306-mutation-controls.py`, rc 0
```
T306 CONTROLS: 18/18 bite; originals unchanged (SHA-256 re-verified); scratch removed=True
```
The 18 controls are C1–C5, R1–R5, R6a, R6b and R7–R12.

**Preflight and pin tests:** all rc 0 with 0 FAIL.
- t294-m4i image-audit 55, emulation 33, build-validation 161
- t300-m2s image-audit 56, emulation 66, build-validation 26
- t300-abi-gates 13
- t276 94, t278 382, t281 145, t286 181

**Round tests:**
- t240 17/17 and t247 104/104.
- t253 is 54/56, unchanged. Both failures come from the t252 W5.9 mutation, which predates T-307 and reproduces at 570cb339. It is outside this grant.

### Files changed in this re-check

| File | SHA-256 | Change |
|---|---|---|
| tests/t306-driver-safety.py | e77b730991403b617ab7db9e0a8135e399cd723c22c239acde26f8406afd19a6 | Adds `Q7.*.ki_in_prerestore_log_still_restores` |
| tests/t306-mutation-controls.py | bec0adac2a773ffbf7502214412553bbf4c30cdb2bdddeeea9966e562246484b | Pin 20b2ad5a; R10 corrected; R11, R12 added; P2 retired |
| tests/t240-reseat-resilience.py | ccf5afb9807d0b07e91dce6b615989964693b5e657f6e2a211660fcbad288607 | Unchanged |

### Final verdict: SIGN-OFF WITH CONDITIONS (owner decisions only)

C-1 (F1), C-2 (F2) and C-5 (F3) are **closed**. No condition requiring a fix remains.

Two owner decisions are carried unchanged:

| # | Decision | Status |
|---|---|---|
| C-3 | A mid-session reconnect is not re-guarded. Zero-pop and t294/t300 guard once, before the first arm (`RESIDUAL.t300.brn_after_midsession_reconnect`: 8 arms after a card change behind a reconnect). The owner either accepts this with an attestation that the card is untouched during unattended runs, or orders a re-guard after every reconnect. | Owner decision |
| C-4 | The ABI classifier (standing gate and in-process copy) misses most classes of callee-saved writes. The pinned images are clean by capstone, so this is not blocking for them. The classifier must be widened before any new image is pinned. | Owner decision |

All live paths reviewed (legacy CLI `--run`, CLI zero-pop, t294, t300) meet the owner's wording, subject to C-3 and C-4:
- the `.brn` guard runs on every `--run` path, before any arm;
- pins and gates are checked before any USB access, and fail closed;
- every exit path either restores and reads back, or ends with an explicit power-cycle warning.

## T-313 addendum (2026-12-04, analyst)

C-3 and C-4 were approved by the owner as requirements and are implemented and
verified under T-313 (XHF-529). The bodies above are the historical T-307 record;
the current hashes supersede the "files under review" table:

- `tools/h12/sidc-payload.py` `5cc2c9b5…` (was `20b2ad5a…`)
- `scripts/disassembly/t294_dual_read_session.py` `145fabd1…` (unchanged since `822c2a0f…`)
- `scripts/disassembly/t300_strap_read_session.py` `9eb693be…` (the `db34d003…` above predates the lead's item-D F107 comment at `82e7980`, which made it `b81d12db…`)

C-3: the once-per-session zero-pop guard is now re-run before the next arm after a
reconnect (restore+stop when the slot is armed); `RESIDUAL.t300.brn_after_midsession_reconnect`
is now the counted PASS `Q8.c3.t300.brn_after_midsession_reconnect` (0 arms after the
change). C-4: the classifier is widened; the new corpus and pinned-image properties
pass (0 under-approximation on a capstone 5.0.7 differential; 0 disagreement with the
standing gate on the pinned code). The standing gate file itself remains narrow
(outside the T-313 grant); see `research/tooling/T-313-driver-conditions-c3-c4.md` §7.
Suite 145/145, controls 20/20.
