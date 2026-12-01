# T-240 — reseat-resilient `--run` for `tools/h12/sidc-payload.py`

**Task:** T-240 (Linear XHF-415), 2026-11-30. **Scope:** offline tooling only — no
USB, camera, flash or live round was performed for this patch. Base commit
`a69beed` (clean tree on start). Deliverables: the patched tool
`tools/h12/sidc-payload.py`, the stub suite `tests/t240-reseat-resilience.py`,
and this report. The owner gate and the PTP command sequence are unchanged.

## Result

| Req | Claim | Grade | Evidence |
|---|---|---|---|
| R1 | Reconnect at startup, at every owner-pause resumption, and reactively on USBError 19 | **PASS** | `_clean_round`, `_startup_run`, `_startup_restore`, `_drop_race`, `_midround_drop` |
| R2 | Bounded retries; exhausted link aborts restore-first and warns loudly | **PASS** | `_never_recovers`, `_bounded_reconnect` |
| R3 | `0x201E` → another port reset; `CloseSession 0x200A` informational | **PASS** | `_stale_tid`, `_close_200a` |
| R4 | `--plan` / `--check-image` byte-identical to the pre-patch output | **PASS** | sha256 `649ba660…` / `a375d2e7…`, `diff` empty |
| R5 | `--run` still refuses without `--i-understand-this-is-owner-gated` | **PASS** | `_gate_refusal` (rc 2, `REFUSING`) |
| R6 | Stub transport proves the recovery, and the suite fails when the logic is bypassed | **PASS** | 17/17 checks; mutations M-A/M-B below |

Suite result line: **`T-240 reseat-resilience: 17/17 checks PASS`** (exit 0).

## The incident this fixes

2026-11-30, the live payload round (T-239, runbook §27). `sidc-payload.py --run`
opened one PTP session at start and kept it through the round. At the first
card-in the camera re-enumerated; the next `0x1027` Send raised on the stale
handle and the tool died:

```
[15:56:27] CloseSession best-effort failed (ignored): [Errno 19] No such device (it may have been disconnected)
  File ".../sidc-payload.py", line 299, in run_round
    if not payload_ok(p, f"{label} post-mount"):
  ...
usb.core.USBError: [Errno 19] No such device (it may have been disconnected)
EXIT=1
```

Nothing was pending at the crash point: the `+0x890` family had been restored and
verified before the reseat cue, so the camera was in its stock state. The rest of
the round was driven manually with the proven per-step pattern. Raw log:
`/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/payload-run.log`
(transient; §27 of the runbook is the durable record — not edited by this task).

## The proven recovery pattern (day facts, encoded as-is)

Per attach, PTP sessions do not survive a re-enumeration. The manual pattern that
worked at **every** subsequent step, including ops issued while the card was out:

1. release the stale handle;
2. `dev.reset()` the device;
3. re-find `usb.core.find(idVendor=0x04cb, idProduct=0x030a)`;
4. open a fresh session.

Supporting facts: `OpenSession` on a second open returns `0x201E` (the camera
still holds tid 1); `CloseSession` returns `0x200A` (informational only);
`dev.reset()` is the proven stale-session cure; the armed state persists across
port resets.

## Design of the patch

A new `Link` class wraps the validated `PtpUsb` transport from `tools/h12/sidc-write.py`
(still loaded through `importlib`, unchanged). Two layers, as R1 requires:

* **Proactive** — `run_live()` calls `link.reconnect(...)` at startup, and
  `_pause()` calls it after every owner cue returns (both card-out and card-in).
* **Reactive** — `Link.read16/write16` catch a stale-handle error, reconnect, and
  re-issue the command once. `is_disconnect()` accepts only `OSError` with
  `errno == 19` (or an `OSError` carrying the "No such device" text); timeouts,
  protocol stalls and other USB errors propagate and abort exactly as before.

Retry/recovery budget: `RECONNECT_RETRIES = 3` attempts of
(reset → re-find → open) with `0.5 s` backoff and a `0.75 s` post-reset settle
(`RESET_SETTLE_S`); `CLEANUP_RETRIES = 5` for the restore-first cleanup.
`OpenSession 0x201E` is handled by another port reset inside the same budget
(R3); `CloseSession 0x200A` is attempted once at the end and only logged.

Re-issuing a command after a reopen is safe by construction: every window write
is a fixed 4-word block at a fixed offset, immediately followed by a read-back
verification, and the `+0x890` family is restored+verified before every reseat
cue. A repeated write is therefore the same write, never a partial change.

Abort discipline (R2): a `LinkLost` from any operation unwinds to
`run_round()`'s restore-first cleanup. The cleanup widens the reconnect budget
and attempts the family restore if any connection can be re-established; if it
cannot reach the camera or cannot verify the restore, it prints a loud warning
("the hook could NOT be verified restored … Do NOT reseat, power-cycle or
re-run …") and returns non-zero. New exit codes: `70` link lost, `71` cleanup
could not verify. No path exits silently. Startup-open failure is `3`; a
`--restore` that cannot open/verify is `4`/`1`.

**Unchanged:** `plan()`, `_check_image()`, every payload/gadget constant, the
exact PTP command order, all pre-existing abort codes (10/11/12/20+/30+/40+/41+/50/51/60),
the owner gate, and the boundary list (still no `0x1025` and no
`0x1021`–`0x1026` in the tool — grep matches only the boundary sentence).

## R4 — plan identity (pre vs post)

The pre-patch tool was materialized read-only from git and both CLIs were run
with isolated Python:

```
git show a69beed:tools/h12/sidc-payload.py > /tmp/pre.py
python3 -I /tmp/pre.py --plan > plan.pre
python3 -I tools/h12/sidc-payload.py --plan > plan.post
diff -u plan.pre plan.post          # empty
python3 -I /tmp/pre.py --check-image > check.pre
python3 -I tools/h12/sidc-payload.py --check-image > check.post
diff -u check.pre check.post        # empty
```

```
649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300  plan (pre and post)
a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157  check-image (pre and post)
```

The suite pins both hashes (`PLAN_SHA256`, `CHECK_IMAGE_SHA256`) so a future
change to the command sequence fails the T-240 suite on purpose.

## R6 — the stub suite (and why it is not vacuous)

`tests/t240-reseat-resilience.py` loads a fresh copy of the tool per scenario and
drives `run_round`/`run_live` through a fake transport that models the PTP
surface (`0x1002/0x1014`, `0x1027` reads/writes), per-handle epochs (a handle is
stale once the device re-enumerates), owner cues, and scripted drops. It never
imports `usb` and never opens a device.

Fault points are located from a clean trace, not hard-coded: the first data op
after the third session open (post-reseat) and the `+0x890` write of the payload
entry. Each scenario asserts the completed hook-write sequence
(`D → family → I → family → payload → family`), the intact payload words, the
final family, and the session/reopen counts.

```
PASS  R4 plan output byte-identical (sha256)  (649ba660db2f775d…)
PASS  R4 check-image output byte-identical (sha256)  (a375d2e705d0983f…)
PASS  R5 --run without the gate refuses (rc 2)  (rc 2, REFUSING)
PASS  R1 --run startup opens one fresh session  (7 opens, 7 port resets, rc 0)
PASS  R1 --restore startup restore PASS  (one startup session, family verified)
PASS  R1 clean round with card-in re-enumeration completes  (6 hook writes, payload intact, final hook = family)
PASS  R1 reactive: drop racing the first post-reseat op (attempt 18)  (reconnected, rc 0, 8 opens)
PASS  R1 reactive: spontaneous mid-round drop (attempt 31)  (reconnected on the payload write, rc 0, 8 opens)
PASS  R2 never-recovering camera: bounded abort + restore attempt + warning  (rc 70, 13 open attempts total, warning emitted)
PASS  R3 0x201E -> another port reset, no CloseSession in recovery  (one extra port reset, no recovery CloseSession, final close 0x200A ignored)
PASS  R3 CloseSession 0x200A stays informational  (0x200A returned, ignored, no exception)
PASS  R2 reconnect budget is bounded  (3 attempts, then LinkLost)
PASS  R2 disconnect classifier is scoped to ENODEV  (ENODEV only; timeouts/protocol errors propagate)
PASS  M-A bypass reopen -> clean round FAILS (suite is not vacuous)  (failed as required (rc 70))
PASS  M-A bypass reopen -> drop-race FAILS  (failed as required (rc 70))
PASS  M-B bypass reactive check -> mid-round drop FAILS  (failed as required (StubUSBError))
PASS  M-B bypass reactive check -> proactive reseat still completes  (proactive path is independent of the reactive check)

T-240 reseat-resilience: 17/17 checks PASS
```

**Mutation check (F63 lesson).** The suite must fail when the logic it claims to
test is removed:

* **M-A** — after the startup open, `Link.reconnect` is replaced by a no-op.
  The clean round now hits the stale handle at the first post-reseat op and
  aborts rc 70; the drop-race scenario likewise aborts rc 70. The suite reports
  those as failures, so the green result above is not a vacuous pass.
* **M-B** — `is_disconnect` is forced to `False` (reactive path bypassed). The
  mid-round drop now fails with the raw transport error (no silent masking), while
  the card-in scenario still completes because the proactive pause reopen alone
  covers it. This shows scenario (a) genuinely exercises the proactive path and
  scenario (b) genuinely exercises the reactive path.

Boundedness in the never-recover case: one failing data op, then `3` failed
reconnect attempts, then `5` failed cleanup attempts — 13 open attempts total
(5 healthy + 8 in the dead phase), 9 transport faults, then rc 70 with the loud
warning. No loop can exceed the budgets.

## What the stubs do and do not prove

Covered deterministically: the control flow (when a reset+reopen happens, in what
order, with which budgets), the re-issue-after-reopen behavior, the 0x201E path,
the informational 0x200A, the restore-first abort, the gate, and command/plan
identity.

**Not covered — only a live round can confirm:**

* that a reset + `0.75 s` settle is always long enough for this camera's
  re-enumeration (the stub models a reset as instantaneous; the day evidence says
  the pattern worked across five sessions, not that 0.75 s is the optimum);
* that every reseat re-enumerates, or that the 2026-11-30 one was intermittent —
  the patch deliberately assumes neither: it resets at every pause *and* handles
  a single unexpected drop reactively;
* that the camera accepts `OpenSession` immediately after a reset on every
  occasion (stubbed as always `0x2001`; the retry budget covers a transient
  `0x201E`/failure, but repeated refusal is untested on hardware);
* that a reopen during the baseline stability sequence cannot perturb the
  placement (the interrupted op is a read, or an idempotent verified write);
* any libusb behavior other than ENODEV on a stale handle (the classifier is
  deliberately narrow).

The baseline-mismatch, placement-mutation and head-read checks are unchanged and
still run before/after every pop, so a real round still aborts on unexpected
device state.

## Reproduction

```
# stub suite (offline, deterministic, no device)
python3 -I tests/t240-reseat-resilience.py            # verbose
python3 -I tests/t240-reseat-resilience.py --check    # failures + summary

# plan identity
git show a69beed:tools/h12/sidc-payload.py > /tmp/pre.py
diff <(python3 -I /tmp/pre.py --plan) <(python3 -I tools/h12/sidc-payload.py --plan)
diff <(python3 -I /tmp/pre.py --check-image) <(python3 -I tools/h12/sidc-payload.py --check-image)

# gate (refuses; no USB touched)
python3 -I tools/h12/sidc-payload.py --run; echo $?    # 2
```

A future live round is still one command —
`python3 -I tools/h12/sidc-payload.py --run --i-understand-this-is-owner-gated`
— but it remains behind the owner's explicit go; this task does not authorize it.

## Files

| Path | sha256 |
|---|---|
| `tools/h12/sidc-payload.py` (patched) | `9062ea1bd63e7cd03a9c9010ca1070de05a33b6941d48e3552a0595ed7fc7b44` |
| `tests/t240-reseat-resilience.py` | `19aac4962ae0c96383da98a21b5cdb095f73042eb3607f551d1158c30259e1e5` |

(The hashes are of the files as committed with this report; this report's own
hash necessarily changes with it.)

## Residuals

* Nothing here verifies the patch on hardware; the next smallest experiment is a
  single owner-gated round using `--run` end to end, watching for the
  `reconnect: owner action complete` lines at each pause and the counter
  `0x5A5A0000 → 0x5A5A0001`.
* `RESET_SETTLE_S` is a conservative choice, not a measured value; if a real
  reset ever needs longer, the 3-attempt reconnect budget absorbs it.
* A failed startup reset now removes the old "open then 0x201E/CloseSession"
  path; the stubbed 0x201E case covers the reset-retry behavior, not the
  camera's exact post-reset timing.
* The transient crash log cited above may not survive the machine's temp
  cleanup; runbook §27 is the durable record and was not edited.
