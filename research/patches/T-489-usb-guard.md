# T-489 — USB-exclusivity guard + pre-A0 read-only PTP smoke (Rev 2 host tooling)

Offline Tier-0 host tooling only. No USB was opened, no daemon was
signalled, and no payload/driver/wrapper byte was changed by this
task. All self-test activity used injected fakes.

## What was NOT emulated or tested

- **No live run of either tool.** The guard's real `subprocess.Popen`
  spawn of the pinned wrapper, the real `/usr/bin/killall` invocation,
  and the smoke test's real `Link`/`PtpUsb` USB open have never run.
  The self-test proves the orchestration with fake children, fake
  killall runners and a fake driver/link stack only.
- **The 120 s smoke budget is `signal.setitimer(ITIMER_REAL)` raising
  `TimeoutError` in the main thread.** If the main thread is blocked
  inside a long native USB bulk read, Python-level signal delivery may
  be delayed until that call returns or is interrupted. The timer is a
  backstop, not a hard real-time kill of a hung native read.
- **macOS exclusivity itself is unproven.** Whether repeated
  user-space `killall -TERM icdd ptpcamerad` keeps the USB interface
  free for the whole session (launchd respawn races, `ptpcamerad`
  relaunch behaviour, other holders such as Photos/Image Capture)
  can only be shown by the owner's live smoke run in the Rev 2 plan.
- **The pinned wrapper's own live behaviour is unchanged and
  untested here** — that is the point of Rev 2 (zero camera-side
  changes), but it means this task adds no evidence about the wrapper.

## Why (Failure X128 / XHF-741)

Live attempt 1 of the V1+V3 proving-flash session (plan commit
`f4d2e13`) reached the A2 priming refusal, the owner plugged USB, and
the pinned wrapper exited `rc=1` at `link.reconnect` with
`LinkLost: no session after 3 attempts: [Errno 13] Access denied`
**before** `D.real_run` was called — zero bytes to the camera.
`icdd` (launchd KeepAlive, respawns ~1 s after SIGTERM; user-owned, so
user-space SIGTERM works without sudo) and `ptpcamerad` (also
user-owned) held exclusive macOS USB/PTP access. Owner directives for
Rev 2: keep wrapper/driver/signed candidate/stock byte-identical;
(**Note 1**) suppress for the **entire** wrapper-child lifetime
because `t443_session_driver.py` reconnects / port-resets between
legs; (**Note 2**) prove `EACCES` dead with a read-only smoke test
before the Firmware Update menu OK press.

## Deliverables (exact SHA-256 and byte sizes)

| File | SHA-256 | Bytes |
|---|---|---:|
| `scripts/patches/t489_usb_exclusivity_guard.py` | `b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319` | 13765 |
| `scripts/patches/t489_ptp_smoke.py` | `2f51dc6fa403473e82fa66e3a1e9a5ef1b2744b04142448471d1caec47615f98` | 10631 |
| `tests/t489-selftest.py` | `92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335` | 22901 |

Newly computed pin, recorded for the smoke gate:
`tools/h12/sidc-write.py` SHA-256 =
`136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c`
(13628 B; `PtpUsb.close_session()` sends `0x1014` best-effort,
`PtpUsb.close()` calls `usb_util.dispose_resources(self.dev)`).

Pinned inputs verified byte-identical before and after all work
(re-hashed by the self-test's final checks):

| Input | SHA-256 |
|---|---|
| `scripts/patches/t443_live_wrapper.py` | `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` |
| `scripts/patches/t443_session_driver.py` | `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` |
| `tools/h12/sidc-payload.py` | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| `tools/h12/sidc-write.py` | `136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c` |
| `build/images/t482-v1v3-proving-signed.dat` | `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` |
| `firmware/original/2.00/FPUPDATE.DAT` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

## Evidence

Command (exact): `/usr/local/bin/python3 -B tests/t489-selftest.py`

Result: **`SUMMARY: 52 PASS, 0 FAIL`**, exit 0. The suite is 100%
offline: fake killall runners, a scripted fake child
(`FakeChild.wait`), fake `killpg`/sleep, staged fake repo roots in
`tempfile.TemporaryDirectory`, and a fake driver/`Link` stack. It
signals no real daemon and opens no USB device. Checks include, per
the task spec:

- default killall argv is exactly `["/usr/bin/killall", "-TERM", name]`
  for `icdd`/`ptpcamerad` only, `check=False`, `timeout=2.0`, no
  sudo, no SIGKILL; nonzero exit (not running) is ignored;
- suppression continues into the **final third** of a 0.36 s fake
  child lifetime (the "stop after first open" regression test);
- suppressor thread stopped+joined (`not is_alive()`) after child
  rc=0/1/5, timeout, KeyboardInterrupt and unexpected exception;
- timeout exits 99 with process-group SIGTERM, ≤3 s grace, then
  SIGKILL + reap (and a SIGTERM-suffices variant with no SIGKILL);
  KeyboardInterrupt exits 130; unexpected exception exits 98 with
  traceback to log+console;
- child spawned **exactly once** in every outcome; argv exactly
  `["/usr/local/bin/python3", "-B", "scripts/patches/t443_live_wrapper.py", log_rel]`,
  `cwd=REPO`, `start_new_session=True`, `stderr=subprocess.STDOUT`,
  `log_rel` verbatim repo-relative;
- pre-spawn refusals exit 2 with popen called 0 times and killall
  called 0 times: wrapper pin mismatch, pre-existing console,
  `../` and nested traversal, path outside
  `research/sessions/logs/`, absolute path, nonexistent canonical
  log, empty canonical log;
- smoke pins pass on the real repo; a tampered expected hash exits 2
  with the driver loader never called and the suppressor never
  entered; driver AST check confirms exactly `SESSION_APPROVED =
  [False]` and `GO_REQUIRED = ["OWNER-GO-T443-DRYRUN"]` assignments;
- smoke orchestration with the fake stack: exact order
  `load_module → load_writer → Link(retries=1) → ZpLinkIO →
  reconnect("pre-A0 read-only smoke test") → guard → close_session →
  close`; clean path emits the exact
  `SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB close clean`
  and exits 0; guard-`False`, reconnect-exception and `TimeoutError`
  paths exit 1 (`SMOKE FAIL`) with both closes still attempted in
  `finally` and the suppressor context balanced; a `close_session`
  exception is logged (`SMOKE NOTE`) and does not mask the pass;
- AST audit of `t489_ptp_smoke.py`: no call attribute in
  `{write16, read16, trigger, arm, run_round, real_run, write, cmd}`
  and no integer literal in `0x1021..0x1027`;
- both tools have no import side effects (`main()` only under
  `__main__`), and all six real pinned artifacts re-hash unchanged
  at the end of the suite.

`git status` after the work: only the four new T-489 files untracked;
`git diff --exit-code` clean (zero tracked-file modifications). No
`.pyc` for the new modules (`python3 -B` throughout; the self-test
also sets `sys.dont_write_bytecode`).

## Design notes

### Guard (`t489_usb_exclusivity_guard.py`)

- `Suppressor` is importable and shared verbatim with the smoke test
  (no duplicated killall code). Injectable `killall_fn(names,
  timeout_s)`; the default runs
  `subprocess.run(["/usr/bin/killall", "-TERM", name], DEVNULL,
  DEVNULL, timeout=2.0, check=False)` per exact name — never sudo,
  never SIGKILL on daemons. The loop runs on a daemon
  `threading.Thread` paced by `threading.Event().wait(interval_s)`
  (default 0.1 s) and signals **immediately on start**, so holders
  are already suppressed before the child spawns (plus a 0.3 s settle
  sleep, injectable). One `killall_call` is counted per pass (each
  pass signals both names). Exceptions inside the killall callable
  are counted per error type and logged once per distinct error —
  the thread never dies silently and never crashes the guard.
- Pre-spawn refusals (exit 2, **nothing spawned, suppressor never
  started, killall never called**), in order: (1) wrapper SHA-256 ≠
  pinned `93afa3ba…cc85`; (2) canonical `log_rel` not a relative path
  resolving inside `research/sessions/logs/`, or missing/empty (the
  lead pre-writes the header; the guard only appends); (3) console
  path invalid or already existing (created exclusively with
  `open(..., "x")` before spawn, then reopened append as the child's
  stdout/stderr sink). Both paths reject `..`, absolute paths and
  anything resolving outside the logs directory.
- The child is spawned **exactly once, never retried**:
  `["/usr/local/bin/python3", "-B", "scripts/patches/t443_live_wrapper.py", log_rel]`
  with `cwd=REPO`, stdout+stderr to the console file,
  `start_new_session=True` (own process group — group signals can
  never hit the guard or its parent shell). Suppression runs for the
  **entire** child lifetime until `child.wait(timeout=timeout_s)`
  returns (default 3600 s). Normal/nonzero exit passes the child's
  exact rc through and logs `WRAPPER_RC=<rc> in <secs>s` to stdout,
  the canonical log (append) and the console file.
- Timeout: `os.killpg(child.pid, SIGTERM)`, grace ≤3 s second wait,
  then `SIGKILL` to the group if still running, reap, exit 99.
  KeyboardInterrupt: group cleanup, exit 130. Unexpected exception:
  traceback lines to log+console, group cleanup if the child is not
  already reaped (a `poll()`-based check prevents signalling a
  reaped child's group), exit 98. Cleanup is `BaseException`-
  tolerant so a second Ctrl-C during teardown cannot strand the
  child. The suppressor is always stopped and joined in `finally`
  (with a warning if it somehow survives the join timeout), and the
  console handle is always closed. There is no path that leaves a
  live child or a live suppressor thread behind (short of SIGKILL of
  the guard itself, which no host tool can survive).

### Smoke (`t489_ptp_smoke.py`)

- CLI `--log <repo-relative path under research/sessions/logs/>`,
  optional `--timeout` (default 120 s). The log must be relative,
  inside the logs directory, and pre-exist non-empty; `SMOKE …` lines
  are appended to it and printed.
- Pin gates run **before** the suppressor starts and before the
  driver is imported: SHA-256 of wrapper, driver, `sidc-payload.py`
  and `sidc-write.py` (the latter computed for this task, above),
  plus an AST check on the driver **text** (no import) requiring
  exactly one `SESSION_APPROVED = False` constant assignment and
  exactly one `GO_REQUIRED = "OWNER-GO-T443-DRYRUN"` assignment. Any
  failure prints `SMOKE PIN FAIL` and exits 2 without touching USB.
- Inside `with Suppressor():` and a `signal.setitimer(ITIMER_REAL,
  timeout_s)` budget raising `TimeoutError` (timer cancelled and
  previous handler restored in `finally`; suppressor `__exit__`
  runs on timeout): `D._load_module()`, `mod._load_writer()`,
  `Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset,
  log_fn=log, retries=1)` — so at most one port reset, one
  `PtpUsb()` and one OpenSession (`0x1002`, param `[1]`, expects
  `0x2001`) — then `link.reconnect("pre-A0 read-only smoke test")`,
  then `D.guard(mod, io, print_fn=log)` (the `.brn` guard: standard
  `0x1007`/`0x1008` only, via the whitelist adapter). A `False`
  guard result is a smoke failure. `link.close_session()` (best-
  effort `0x1014`) and `link.close()` (USB dispose) run in `finally`
  on every path after Link construction; close exceptions are logged
  and do not mask an otherwise-clean pass (both closes are
  internally best-effort in the pinned transport). Full pass prints
  exactly `SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB close clean`
  and exits 0; any failure/timeout prints `SMOKE FAIL: <type>: <msg>`
  and exits 1. The AST audit proves the script never calls
  read/write/trigger/arm/run/real_run paths and carries no
  `0x1021..0x1027` literal; `0x1027` is never touched.

### Failure modes and recoverability (host tooling)

- Guard wrong about liveness: it can only SIGTERM two named
  user daemons (both launchd-respawned; worst case Photos loses its
  PTP helper during the session) and, after a full 3600 s timeout,
  SIGKILL only the child's own process group. No camera-side state
  is written by either tool beyond the smoke's single read-only
  session + one port reset.
- Smoke wrong about `EACCES`: it fails visibly (`SMOKE FAIL`, exit 1)
  before any Firmware Update menu action — that is its purpose.
- A wedged native USB read in the smoke may outlive the SIGALRM
  budget (see "What was NOT emulated"); recovery is owner Ctrl-C /
  replug, with the suppressor context exiting as the exception
  propagates. No CFG/flash state is affected either way.

## Residual risks for the independent validator

1. Attack the timer claim: does `setitimer` actually interrupt a
   hung pyusb bulk read on this macOS/Python, or only byte-code
   boundaries? Consider whether the lead wants a subprocess wrapper
   (the spec allowed either; signal was preferred for code reuse).
2. Attack the `poll()`-before-killpg check and the `child_reaped`
   reasoning in the unexpected-exception path (zombie vs reaped vs
   running races, process-group-id reuse windows).
3. Attack the path validation: symlink escapes (`resolve()` should
   cover), `logs_dir in candidate.parents` strictness, case-folding
   on APFS, and the console create-then-reopen window.
4. Attack `check_driver_ast`: exactly-one-assignment semantics vs
   the real driver (BFS `ast.walk`, non-constant values,
   `AnnAssign`), and whether `SESSION_APPROVED` read sites could
   disagree with the assignment site.
5. Re-run the self-test fresh and confirm 52 PASS / 0 FAIL, then
   re-hash all six pinned artifacts independently; check
   `git diff --exit-code` is clean apart from the four new files.
6. Live-only unknowns the validator cannot close offline: whether
   0.1 s suppression actually keeps `icdd`/`ptpcamerad` down for a
   full multi-leg wrapper run, and whether `retries=1` smoke
   reconnect behaves on the real camera (one port reset).
