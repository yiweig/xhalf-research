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
