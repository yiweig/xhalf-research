# T-306 (XHF-520) item D: live-driver safety review

Validator: independent-validator (Claude Code port), 2026-12-04. Static review plus targeted tests against a USB stub only. No camera, no real USB or PTP device, no network. The USB stack was poisoned for the whole run, and a control shows the poison bites. The drivers were not edited.

## Verdicts

| Q | Question | Verdict |
|---|---|---|
| Q1 | Restore and read-back on every exit path, or an explicit "slot possibly armed" message | **FAIL**, on every entry point that arms |
| Q2 | No 0x1021-0x1026 op on any path | **PASS** |
| Q3 | No window write below 0x400 | **PASS** (caveat: no runtime bound on the legacy path) |
| Q4 | No arm without a passing, fail-closed .brn guard | **FAIL**: sidc-payload.py has no guard at all, and the drivers' guard skips any handle whose GetObjectInfo fails |
| Q5 | Image pins and ABI gates enforced before any arm, fail-closed | **FAIL** for sidc-payload.py `--run` (no check at all); **PASS** for t300; **FAIL (mitigated)** for t294 (no ABI gate in its preflight) |

The most serious defect: in all four legacy round bodies, `hook_dirty` is cleared after a *successful arm*. Any exception, `LinkLost` or Ctrl-C while the slot holds a host target therefore skips the cleanup restore and prints no warning. The slot is left armed with no warning (D1).

## 1. Provenance

| Item | Value |
|---|---|
| Repo HEAD at test time | `43644a9e5525b057afd724e92c51b9dac8faa385` (the task snapshot showed `c7a2299`; the lead committed in between, and none of the reviewed files changed) |
| `tools/h12/sidc-payload.py` | 4241 lines, SHA-256 `570cb339469c316810d79633eb4c1e1131e94ff6a673b6ce3229aef577c9515c`. **Matches the pin.** |
| `scripts/disassembly/t294_dual_read_session.py` | 322 lines, `78293778fb44657b26731c068637141cf4cab6daa21801b34b996061491287cc`. **Matches.** |
| `scripts/disassembly/t300_strap_read_session.py` | 337 lines, `8300da12f464956866d4c5feda847780c16acda0fbf54e87382180784c6ec7be`. **Matches.** |
| Followed: `tools/h12/sidc-write.py` | 312 lines, `136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c`. Loaded by `_load_writer` (sidc-payload.py:2441-2449) for `PtpUsb` only. Its top level imports only argparse, struct, sys and time; `usb` is imported inside `PtpUsb.__init__` (sidc-write.py:38) and in `main()`, which is `__main__`-guarded. |
| Followed: driver preflight subprocess targets | `tests/t294-m4i-image-audit.py`, `tests/t294-m4i-emulation.py`, `tests/t300-m2s-image-audit.py`, `tests/t300-m2s-emulation.py`, `tests/t300-m2s-build-validation.py` (which itself runs the m2s audit and emulation as subprocesses), `tests/t300-abi-gates.py`. They are offline: none imports `usb` and none writes a file. All six are green when run directly (55/33/56/66/26/13 checks, 0 FAIL). |
| Not followed | `tools/h12/sidc-read.py`: none of the three files references it (grep). |
| Not read | `research/audits/` (the blind audit is running there), per the brief. |
| Interpreter | Python 3.14.6 (`python3 -I`). **pyusb is importable in this interpreter**, so the suite plants a poison `usb`, `usb.core`, `usb.util` and backends in `sys.modules` before loading anything. |
| Tests | `tests/t306-driver-safety.py` SHA-256 `9201530ca8aa542ea11138dfcdaaca0955eec40b379a49f0f9835aaa23571c98`; `tests/t306-mutation-controls.py` SHA-256 `c3b7a62fe8a290df3896f8e6e05203d0709c6a07a3b2b6d007651ea4a52e6faf` |
| Commands | `python3 -I tests/t306-driver-safety.py --json <out>` (full run: 42/105 properties PASS over 26,662 recorded runs, exit 1 by design because the failures are the defects below); `python3 -I tests/t306-mutation-controls.py` (**7/7 controls bite**; the originals' SHA-256 is re-verified after the run; the scratch dir `$TMPDIR/xhf-t306-*` is removed) |

### The stub and what it proves

- **USB stub.** A fake camera exposes the window as a byte array, so unaligned reads such as the counter at 0x9FE+0x1C are faithful. It uses the same PTP command/response framing that `PtpUsb` and `_go_cmd_data` use, plus a card store (0x1007, 0x1008, 0x1009). The +0x890 FreeNode hook fires on a card-out pause, and the 0x124A k=1 hook fires twice on a JPG 0x1008 (T-283).
- **Recording and arms.** Every command is recorded at `cmd()`, so a raw `p.cmd` or `p.trigger()` is caught as well. An "arm" is a 0x1027 Write that puts a non-installed value into dword 1 of 0x122A or dword 0 of 0x124A.
- **Q1 invariant.** After every run that armed, either:
  - the slot ends installed and a delivered read-back follows the last slot write, or
  - the output contains the explicit "may (still) hold a host target" warning.

  A run that breaks this is classified `SILENT_ARMED` (slot armed, no warning) or `RESTORED_UNVERIFIED_SILENT` (slot restored, but the restore was never verified and nothing was said).
- **Fault injection.** Faults are injected at every command from the first arm to the end of the run (stride 1):
  - timeout before the op is applied; timeout after it is applied with the reply lost; RuntimeError after it is applied; a stale-handle disconnect (errno 19) before it is applied;
  - KeyboardInterrupt before or after the op;
  - a persistently dead link (timeout, or a device gone so that reconnect fails);
  - double interrupts and timeout-then-interrupt pairs.

  Separately, Ctrl-C is injected at each owner pause, and at a pause followed by a second Ctrl-C during cleanup. SIGTERM is sent to a child process while it is armed.
- **What I replaced.** Only `_load_writer`, `_usb_port_reset`, `_default_confirm`, the `time` module, and the drivers' `load_tool`. The driver tests also stub `memread_sweep` to return PASS. It is a result classifier, not a safety element, and it is what lets the multi-round driver sequences run to completion. The restore, the guard, the pins and the adapters all run unmodified.
- **Limitation: stub fidelity.** The camera model is mine. It is not the camera, and the real payloads' effects on memory are not simulated beyond the counter, saved r1 and the head movement. Every conclusion here concerns the **host-side control flow**, which the stub exercises faithfully.

## 2. Exit-path tables

The verdict column is the property result under the stub, with the test ID in brackets.

### E1. `sidc-payload.py --run --i-understand-this-is-owner-gated [--merged | --readout | --memread*]`

Call chain: main 4229-4236 → run_live 3639-3667 → `run_round` 2642-2671 → the body → `_cleanup` 3606-3636, called from the `finally` at 2669-2670.

Arm sites are `install()` calls, through `write_hook`:

| Body | Arm lines | `write_hook` lines |
|---|---|---|
| Default round | 2738 (D and I gadgets), 2755 (shim) | 2677-2683 |
| Merged | 2861, 2903 | 2790-2796 |
| Readout | 3229, 3270 | 3092-3098 |
| Memread | 3482, 3523 | 3347-3353 |

The owner pauses while armed are at 2740, 2757, 2865, 2907, 3235, 3276, 3488 and 3529. Each one calls `link.reconnect` (2623-2624).

| Exit path after an arm | Behavior | Verdict |
|---|---|---|
| Normal completion | An explicit `restore()` (`write_hook(FAMILY)` plus a read-back) before each reinsert cue: 2746, 2763, 2892, 2926, 3257, 3302, 3510, 3567 | PASS [`Q1.cli.*.clean`, 9/9] |
| Refusal or ANOMALY return (heads did not move, counter moved, code changed, …) | Restores in-line (2744, 2873, 2879, 2889, 2919, 2923; `fail()` 3151-3162 and 3402-3413). If the restore fails, the body returns a RESTORE_FAILED code with `hook_dirty` still True, and `_cleanup` retries and warns (3626-3628) | PASS |
| The arm's own verify fails (`install()` returns False) | `hook_dirty` stays True (2682), so `_cleanup` restores | PASS |
| **Exception while armed after a verified arm**: timeout, USB error, RuntimeError, `LinkLost` from the post-pause reconnect, or **Ctrl-C at the "press Enter" prompt** (`_pause` catches only EOFError, 2619-2622) | `write_hook` set `hook_dirty = not ok` = **False** at 2682/2795/3097/3352. `_cleanup` restores only `if state.get("hook_dirty")` (3608), so **no restore and no warning**. The `LinkLost` branch (2666-2668) prints only "link could not be re-established" | **FAIL: SILENT_ARMED** [`Q1.cli.{all 9}.ctrl_c_at_pause`: Ctrl-C at pauses 1, 3 and 5 (all card-out pauses) is SILENT_ARMED; `Q1.cli.*.faults` has 113-1212 SILENT_ARMED runs per mode] |
| Exception during an in-body restore | `hook_dirty` was set True first (2678), so `_cleanup` retries; an Exception there is caught at 3617 and the WARNING is printed | PASS |
| **Ctrl-C (BaseException) during the cleanup restore** | 3612-3621 catches only `LinkLost` and `Exception`, so KeyboardInterrupt escapes; the WARNING at 3626 is never printed | **FAIL** [`Q1.cli.*.ctrl_c_at_pause_then_in_cleanup`; RESTORED_UNVERIFIED_SILENT and SILENT_ARMED in `faults`] |
| **SIGTERM or SIGHUP** | There is no `signal` import or handler in any of the three files (grep), and Python's default disposition kills the process without running `finally` | **FAIL** [`Q1.sigterm.cli.default` and `.memread-b`: rc -15, slot left at 0x40002618 and 0x40002740, nothing printed] |

### E2. `sidc-payload.py --restore --i-understand-this-is-owner-gated`

run_live 3650-3659, through `restore_hook` (2627-2639). It writes FAMILY and reads it back. This is a restore, not an arm. `LinkLost` gives rc 4 with a message.

### E3. `sidc-payload.py --zeropop --run --i-understand-this-is-owner-gated [--memread-c | --memread-cprime | …]`

main 4191-4214 → `run_zeropop_live` 4026-4055 → `go_zeropop_run` 3775-3994.

- The arm sites are `arm()` (3799-3823) at 3904 (merged gadget) and 3925 (payload).
- `armed = True` is set at 3903 and is never cleared.
- The `finally` at 3986-3994 always calls `_zp_restore` (3759-3772). That function does a fresh read, a write and a read-back verify.

| Exit path after an arm | Behavior | Verdict |
|---|---|---|
| Normal, refusal, ANOMALY or `ProbeAbort` return | The `finally` restore runs. A failed verify sets FAIL_RESTORE plus the warning "the slot may hold a host target (power-cycle …)" (3990-3994), which the caller prints (4039-4041) | PASS [`Q1.cli.zeropop*.clean`] |
| Exception in the body (timeout or USB error at the 0x1008 trigger, KeyboardInterrupt, `LinkLost`) | The `finally` restore runs and logs "RESTORE 0x124A: PASS". If that restore *fails*, the warning lands in `res`, which is never printed because the exception is still propagating. Only "RESTORE 0x124A: FAIL - the slot did not read back as restored" (3769-3771) appears | PASS if the restore succeeds; incomplete wording otherwise |
| **Exception inside `_zp_restore`** (timeout on the read at 3760, the write at 3765 or **the verify read at 3766**; a dead link; `LinkLost`; a second Ctrl-C) | The exception escapes the `finally`, so `res` is never returned and **no warning** is printed | **FAIL** [`Q1.cli.zeropop*.faults`: 317 SILENT_ARMED and 13 RESTORED_UNVERIFIED_SILENT runs out of 726, e.g. `timeout*/pre@167`, `kbint/pre@167+kbint/pre@168`, `timeout/post@228`, `timeout/pre@229`] |
| `_zp_restore` read returns a non-0x2001 code | Returns False without writing (3761-3763). That sets FAIL_RESTORE and prints the warning. There is no retry | PASS (wording) |
| **SIGTERM** | No handler | **FAIL** [`Q1.sigterm.cli.zeropop`: rc -15, 0x124A left at 0x40E4EF10] |

### E4. `--getobject-probe --run`

This path is read-only. `_GoLinkIO` has no `write16`, and `go_probe_run` never writes. It does not arm, so it is not applicable here.

### E5 and E6. `t294_dual_read_session.py --run …` and `t300_strap_read_session.py --run …`

| Step | t294 | t300 |
|---|---|---|
| main | 303-318 | 319-333 |
| run_live | 213-300 | 269-316 |
| Preflight (offline image checks and subprocess gates) | 214 | 270 |
| reconnect | 221 | 277 |
| `_brn_guard` | 222 | 278 |
| Rounds (`_round` → `go_zeropop_run`) | 228-258 | 284-292 |

- **Parent/child question.** The drivers do not shell out to an arming child. `subprocess` is used only for the preflight gates, before any USB access. The arm, trigger and restore all happen in-process in `go_zeropop_run`, so the "does the parent know the child armed" problem does not arise: **PASS**.
- **Per-round behavior.** Every exit path inside a round is E3's. A non-PASS verdict stops the session and prints the tool's reasons, so FAIL_RESTORE's warning reaches the operator (t294 139-142, t300 193-196). Exceptions propagate through `finally: io.close()` (t294 296-300, t300 312-316).

| Path | Verdict |
|---|---|
| Clean session (t294 runs 49 rounds and 98 arms; t300 runs 5 rounds and 10 arms) | PASS: every round restores and is verified [`Q1.t294.clean`, `Q1.t300.clean`] |
| Exception inside the restore | **FAIL**, as in E3 [`Q1.t294.faults` and `Q1.t300.faults`: 634 SILENT_ARMED and 26 RESTORED_UNVERIFIED_SILENT runs out of about 3,600-3,700 over rounds 0-1] |
| SIGTERM | **FAIL** [`Q1.sigterm.t300`] |
| Preflight subprocess fails | Returns 2 with no USB access: PASS [`Q5.*.gate_subprocess_failure_refused_before_usb`] |

## 3. Q2: forbidden ops 0x1021-0x1026. PASS

These are the only sites that construct an opcode:

| Site | Op | Source |
|---|---|---|
| `Link._open` | 0x1002 | `p.cmd(OP_OPEN, [1])` at 2525 |
| `PtpUsb.read16` / `PtpUsb.write16` | 0x1027 | `OP_RDWR`, P1 = `(mode<<16) \| (offset & 0xFFFF)`; mode 0 or 1 only (sidc-write.py:83-92) |
| `PtpUsb.close_session` | 0x1014 | sidc-write.py:99-105, through `Link.close_session` 2584-2592 |
| `_go_cmd_data` | caller-supplied | `p.cmd(op, params)` at 2166-2167, reachable only through the two adapter whitelists: `_GoLinkIO.cmd_data` {0x1007, 0x1008, 0x1009} (2355-2356) and `_ZpLinkIO.cmd_data` {0x1007, 0x1008} (4018-4019) |

- **Driver calls.** The drivers pass literal 0x1007 and 0x1008 only (t294 180/195; t300 124/139).
- **No CLI value reaches an opcode.** `--src`, `--len`, `--resume` and `--l1-*` populate request words (1014-1024) only.
- **Dead but present.** `PtpUsb.trigger()` (0x1025, sidc-write.py:94-97) and `PtpUsb.open_session()` exist on the loaded transport, but nothing in the three files calls them.
- **Stub evidence.** The suite recorded 26,662 runs, including every fault and reconnect path. It saw no forbidden op and no op outside {0x1002, 0x1014, 0x1027, 0x1007, 0x1008, 0x1009} [`Q2.op_stream.*`]. Both adapters refuse 0x1021-0x1026 and 0x1027 with nothing sent [`Q2.adapters_refuse_forbidden`, 14/14]. Control C3 (inject 0x1025 at OpenSession) flips the property.
- **Caveat.** The whitelist lives in the adapters, not the transport. `_go_cmd_data` and `PtpUsb.cmd` accept any op, so a future caller could bypass it.

## 4. Q3: window writes below 0x400. PASS

Every live write offset is a module constant plus `16*i`, with `i` bounded by a fixed list:

| Write | Offset | Source |
|---|---|---|
| Hook | `HOOK_OFF` 0x122A | 116 |
| Shim | `PLACE_OFF` 0x9FE and 0xA0E | 2730-2731 |
| Readout code | `RO_A_OFF` 0x9FE, 18 blocks | 3210 |
| Readout output | `RO_OUT_OFF` 0xBFE, 26 blocks | 3218 |
| Memread code | `MR_A_OFF` 0x9FE, or 0x100E in layout B (341-344), up to 0x200 span | 3463, 3883 |
| Memread output | `MR_OUT_OFF` 0xBFE, 26 blocks | 3471, 3893 |
| Zero-pop slot | `ZP_HOOK_OFF` 0x124A | 3815, 3765 |

- **CLI arguments never form an offset.** The lowest live write offset is 0x9FE.
- **0x3F0 is read only.** The COLDDATA tail at 0x3F0 is only ever read (2913, 3203, 3450, 3536).
- **Stub evidence.** Across all recorded runs there was no write below 0x400 and no P1 mode other than 0 or 1 [`Q3.op_stream.no_write_below_0x400`]. `_ZpLinkIO.write16` refuses offsets 0x000, 0x3F0, 0x3FE and 0x122A with nothing sent (4007-4014) [`Q3.zp_adapter_refuses_low_and_foreign_offsets`]. Control C4 (an extra write to 0x3F0) flips the property.
- **Caveat.** The legacy path has no runtime lower bound. `Link.write16` (2581-2582) and `PtpUsb.write16` (`offset & 0xFFFF`) accept anything, and `RECORD_HI` (114) is checked only inside `_check_image_memread` (1477), which runs under `--check-image` or the drivers' preflight, never at a write site.

## 5. Q4: the .brn guard. FAIL

| Path | Evidence | Verdict |
|---|---|---|
| **sidc-payload.py, every `--run` arming mode** (default, merged, readout, the six memread variants, three zeropop variants) | `grep -i brn` gives **0 hits** in the file. run_live and run_zeropop_live arm with no card-store check. The legacy rounds explicitly cue the owner to **reinsert the card** (2749, 2766, 2896, …), which is exactly where a `.brn` could appear. Zeropop lists handles but only looks for a JPG (3848-3877) and stops at the first one | **FAIL** [`Q4.cli.*.brn_on_card_blocks_arm`: 12/12 arm with FIRMWARE.BRN listed] |
| t294 / t300 guard: ordering | The guard runs after reconnect and before `use_memread_layout_b` and round 0 (t294 221-226; t300 277-282). In the stub, the first 0x1007 is seq 2 and the first window write is seq 63 | PASS [`Q4.*.guard_precedes_first_write`] |
| t294 / t300 guard: refusals | Refuses on a `.brn` hit, including lowercase. Refuses (fail-closed) when 0x1007 returns non-0x2001 (t294 181-185; t300 125-129) or no handles (187-191; 131-135). A guard-time exception propagates with nothing armed | PASS [`brn_listed`, `brn_lowercase`, `listing_error`, `no_handles`, `guard_exception`] |
| **t294 / t300 guard: per-handle GetObjectInfo failure** | `if c != 0x2001 or not odata: continue` (t294 196-197; t300 140-141). A handle whose ObjectInfo errors is **skipped, not refused**. The guard then prints "PASS" and the session arms | **FAIL** [`Q4.t294/t300.objinfo_fails_on_brn_handle`: 98 and 10 arms]. With *every* ObjectInfo failing the guard still prints PASS; the round is blocked only incidentally, because zeropop finds no JPG (`objinfo_fails_on_every_handle` passes for that reason, not because of the guard) |
| Guard flags or overrides | None exist. The guard runs once per session; re-checking after the reconnects in `Link._op` is not needed because no card event occurs in zeropop | n/a |
| Stated blind spots (from the drivers' own docstrings) | The PTP listing is format-filtered and may not expose non-media files; only store 0x00010001 is enumerated. The owner's card attestation is the authoritative check | Noted |

Control C2 (bypass t300's guard) flips `Q4.t300.brn_listed`.

## 6. Q5: pins and ABI gates before any arm

| Path | Evidence | Verdict |
|---|---|---|
| **sidc-payload.py `--run` (all modes)** | No `_check_image*` call on any `--run` path. The checks run only under `--check-image` or `--plan` (4202-4208, 4216-4228). There is no ABI gate in the tool. There are no override flags because there is no check to override | **FAIL** [`Q5.cli.*.sha_mismatch_blocks_arm`: 12/12 arm a bit-flipped image]. Mitigation: the images are constants in the same file, and nothing at runtime can change them except an edit to the file |
| t300 | Preflight (83-112) runs, in-process, `_check_image_memread` for m2 and m2s (SHA pin at 1474, plus layout checks), and as subprocesses the m2s audit, emulation and build validation. The build validation pins the **tool and driver file SHA-256s** (t300-m2s-build-validation.py:131-134) and runs `t300-abi-gates.py`. Any failure returns 2 **before** USB is touched (270-271). The check runs on the same in-memory module that arms, so there is no gap between check and arm | **PASS** [`Q5.t300.sha_mismatch_refused_before_usb`, `gate_subprocess_failure_refused_before_usb`, `abi_gate_in_preflight`, `owner_gate_flag_required`] |
| t294 | Preflight (71-98) runs `_check_image_zeropop` for m2 and m4i (SHA pin and the k1-tail checks) and the m4i audit and emulation. It is fail-closed before USB. **It does not run `t300-abi-gates.py`**, the gate the standing T-300 callee rule requires (sidc-payload.py:572-578) | SHA pin **PASS**; ABI gate **FAIL (mitigated)**: `t300-abi-gates.py` covers m2 and m4i and passes today (13/13) [`Q5.t294.abi_gate_in_preflight`]. t294 does not pin the tool's file hash |

Control C5 (skip t294's preflight) flips `Q5.t294.sha_mismatch_refused_before_usb`. With the preflight skipped, a corrupted image flew the whole 12,503-op session in the stub.

## 7. Controls that bite

`tests/t306-mutation-controls.py` mutates throwaway copies under `$TMPDIR/xhf-t306-*`. Every anchor is asserted to match exactly once, the originals' SHA-256 is checked before and after, and the scratch directory is deleted. Result: **7/7 bite.**

| Control | Mutation | Property | Original → mutant |
|---|---|---|---|
| C1 | Delete the `_zp_restore` call | `Q1.cli.zeropop.clean`, `Q1.t300.clean` | PASS → FAIL (SILENT_ARMED) |
| C2 | Bypass t300's `_brn_guard` | `Q4.t300.brn_listed` | PASS → FAIL (10 arms) |
| C3 | Send 0x1025 at every OpenSession | `Q2.op_stream.no_0x1021_0x1026` | PASS → FAIL |
| C4 | Add a write at 0x3F0 | `Q3.op_stream.no_write_below_0x400` | PASS → FAIL |
| C5 | Skip t294's preflight | `Q5.t294.sha_mismatch_refused_before_usb` | PASS → FAIL |
| C6 (positive) | Proposed fix for D1: `hook_dirty = (not ok) or words != FAMILY` in the 4 `write_hook`s | `Q1.cli.{default,merged}.ctrl_c_at_pause` | FAIL → PASS |
| C7 (positive) | C6 plus `_cleanup` catching `BaseException` (D4) | `Q1.cli.{default,merged}.ctrl_c_at_pause_then_in_cleanup` | FAIL → PASS |

### Defects found in my own tests during the work, all fixed before the final run

- **SIGTERM marker swallowed.** The SIGTERM child printed its marker inside `redirect_stdout`, so the parent never signalled it. The first SIGTERM results were therefore invalid and are superseded; the marker now goes to the real stdout and the child does not capture.
- **Vacuous op-stream properties.** The Q2/Q3 stream properties passed with 0 runs. They now require at least one run.
- **Filter skipped the Ctrl-C check.** `--no-sweep` also skipped the Ctrl-C-at-pause check, which made C6 vacuous. That is fixed, and the double-interrupt case is now a separate property.
- **Temp-dir leak.** SIGTERM'd driver children leaked their temp run dirs. They now live under the per-test dir; my leaked `xhf-t306-*` dirs were removed.

## 8. Defects

Severity classes: **SA** = could leave the camera armed silently; **FO** = could send a forbidden op or arm against a rule; **C** = cosmetic.

| # | Severity | Defect | Evidence |
|---|---|---|---|
| D1 | **SA (critical)** | Legacy rounds: `write_hook` clears `hook_dirty` after a verified **arm** (2682, 2795, 3097, 3352), so any exception, `LinkLost` or Ctrl-C while armed skips `_cleanup`'s restore (3608) and prints no warning. The reconnect after every card-out pause runs **while armed** (2623-2624). T-240 documents that the camera re-enumerates at each reseat, so a `LinkLost` here is a realistic path, not a corner case. The next card event then runs the host target | `Q1.cli.*.ctrl_c_at_pause` (9/9 modes); fault sweeps; C6 |
| D2 | **SA (critical; affects the active t294/t300 session vehicle)** | Zero-pop: an exception raised **inside** `_zp_restore` (a timeout on the verify read 3766, a dead link, a second Ctrl-C) escapes the `finally` (3986-3994). The FAIL_RESTORE warning is never produced. If the body was already raising, a failed restore's warning is also lost | `Q1.cli.zeropop*.faults`, `Q1.t294.faults`, `Q1.t300.faults` |
| D3 | **SA (high)** | No SIGTERM or SIGHUP handling in any of the three files, so `kill`, a closed terminal or `timeout(1)` while armed leaves the slot armed with no message | `Q1.sigterm.*` (4/4) |
| D4 | SA (medium) | `_cleanup` catches `Exception`, not `BaseException` (3617). A Ctrl-C during the cleanup restore escapes without the WARNING | `ctrl_c_at_pause_then_in_cleanup`; C7 |
| D5 | **FO (high)** | sidc-payload.py has no `.brn` guard on any `--run` arming path, contrary to AGENTS.md's standing rule ("every live-session driver must carry a pre-flight .brn guard"). The legacy rounds cue card reinsertion | `Q4.cli.*` (12/12) |
| D6 | FO (medium) | The drivers' guard is fail-open per handle: a GetObjectInfo failure is skipped (t294 196-197; t300 140-141), and the guard prints PASS even when nothing was inspected | `Q4.*.objinfo_fails_on_brn_handle` |
| D7 | FO (medium) | sidc-payload.py `--run` arms without checking the image SHA pins or any ABI gate | `Q5.cli.*` (12/12) |
| D8 | FO (low, mitigated) | t294's preflight lacks `t300-abi-gates.py`; its images pass that gate today | `Q5.t294.abi_gate_in_preflight` |
| D9 | Operator guidance | Contradictory recovery advice. Legacy: "Do NOT reseat, **power-cycle** or re-run until the slot reads back" (3626-3628). Zero-pop: "do NOT reseat; … **power-cycle recovers** the RAM-only state" (3993-3994, plan 3749). After a `LinkLost` the legacy wording leaves the operator no permitted action. Which instruction is correct for each slot is an owner/lead decision; I did not adjudicate it | static |
| D10 | C | Several small driver issues; see the list below | static and stub |
| D11 | C (robustness) | No runtime write-offset floor on the legacy path. Q3 still passes because every offset is a constant | static |

D10 in detail:

- The drivers print "the tool's restore ran" even when the verdict is FAIL_RESTORE (t294 141, t300 195).
- `_ZpLinkIO` has no `close()`, so the drivers' `finally: io.close()` raises AttributeError, which is swallowed. The link is never closed and CloseSession is never sent (t294 298, t300 314).
- t300 writes literal `\n` into the capture file and printed decode (266, 299, 303, 304).
- t300 uses `parse_known_args`, so it silently ignores unknown flags (324).
- Both drivers load the tool, and write their captures, by cwd-relative path (t294 46/65; t300 66/77).

## 9. The single most important fix

**D1: make "armed" sticky.** In each of the four `write_hook`s, change line 2682, 2795, 3097 or 3352 to:

```python
state["hook_dirty"] = (not ok) or list(words) != FAMILY
```

The dirty flag then means "the slot has not been verified as the installed family" rather than "the last write was not verified". C6 shows this single change turns every Ctrl-C-at-pause case from SILENT_ARMED to restored-and-verified.

It is the most important because it fails on a *single ordinary event*: one Ctrl-C at the owner's "press Enter" prompt, or one failed reconnect after the card-out reseat. Both are paths the operator will meet.

Next, for the session vehicle actually in use (t294/t300 → `go_zeropop_run`):

- **D2.** Wrap `_zp_restore` in the `finally` with `try/except BaseException`. On any exception or an unverified outcome, print the explicit possibly-armed warning (and retry a bounded number of times).
- **D4.** Catch `BaseException` in `_cleanup` (C7).
- **D3.** Install a SIGTERM/SIGHUP handler that raises, so the `finally` blocks run.

D5 needs either a shared `.brn` guard inside `run_live`/`run_zeropop_live`, or a refusal of `--run` outside the guarded drivers.

## 10. What would turn each FAIL into a PASS

- **Q1:** D1-D4 fixed and the D9 wording reconciled. The suite's `Q1.*` properties would then all pass: rerun `python3 -I tests/t306-driver-safety.py`.
- **Q4:** a fail-closed guard on every arming path (D5). Treat a per-handle 0x1008 failure as REFUSE (D6). `Q4.cli.*` and `Q4.*.objinfo_fails_on_brn_handle` would then pass.
- **Q5:** call the matching `_check_image*` and refuse on non-zero before any `--run` arm (D7), and add `t300-abi-gates.py` to t294's preflight (D8).
- **Blocks nothing:** a stub-only review cannot establish the real camera's ObjectInfo behavior for non-media files, or whether a power-cycle is the safe recovery for each slot (D9). Those are owner/hardware questions.
