# T-493 — SIGKILL suppressor + smoke pre-link quiet check (after Failure X129)

Host-only delta. No USB/camera was touched at any point in this task
(no `usb.core.find`, no port reset, no PTP open; the only live
process signals were the owner-directed `killall -KILL` against the
owner's own `icdd`/`ptpcamerad` user daemons in the host-only
suppression check, with the camera off/unplugged). Plan file and
Linear untouched (lead is single writer).

## What was NOT tested

- **No live smoke or wrapper run.** Whether the pre-link quiet check
  plus the continuous 0.1 s SIGKILL loop actually keeps the USB
  interface free through a real `0x1002` open and mid-session
  `link.reconnect` port resets is live-only (Rev 2 S0/A3). The
  host-only check below proves daemon death/suppression on this Mac;
  it does not prove EACCES is dead at the camera.
- **Mach on-demand respawn timing.** `ptpcamerad` respawned once
  during the live sampling window (new PID, below). What triggered
  that respawn (some other Mach client on this host) is unknown; a
  respawn landing between the smoke's settle check and a later
  `link.reconnect` remains possible — the continuous loop is the
  mitigation, the check is the gate, neither is a proof.
- `system_profiler SPUSBDataType` returned **empty output** (length
  0) in this shell context, so the "no `04cb` line" assertion in the
  live script was vacuous there. No USB API was called by any test
  or script in this task regardless; camera-off state rests on the
  owner's direction/context, not on that profiler output.

## Why (Failure X129)

Rev 2 S0 smoke failed `Errno 13 EACCES`: the T-489 suppressor sent
`killall -TERM`, `icdd` died (−15) and respawned via launchd
KeepAlive, but `ptpcamerad` (PID 50261, resident since Dec 17 —
after Sitting 2 ended, which is why Sittings 1/2 never met it)
**ignores SIGTERM**. Empirically `killall -KILL` terminates it; it
is Mach-IPC on-demand (`immediate reason = ipc (mach)`), user-owned
(no sudo), and respawns on Mach demand (observed new PID 35130,
`runs = 7`). Owner direction: uniform `-KILL` on both exact names,
continuous loop for the entire child lifetime, plus a settle +
pre-link daemon-quiet check in the smoke.

## Artifacts (old → new SHA-256 / bytes)

| File | Was | Now |
|---|---|---|
| `scripts/patches/t489_usb_exclusivity_guard.py` | `b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319` (13765 B) | `1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811` (14223 B) |
| `scripts/patches/t489_ptp_smoke.py` | `e83627877f2da271304cd774556bf2e8bd9086ea81ef6c8a84bfa0a069d9eefb` (15235 B) | `a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3` (18001 B) |
| `tests/t493_guard_smoke_delta.py` (new) | — | 17667 B (SHA in git) |

Hard pins re-verified unchanged before and after:
wrapper `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85`,
driver `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8`,
signed candidate `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4`,
stock `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.
Frozen historical tests byte-untouched:
`tests/t489-selftest.py` `92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335`,
`tests/t490_revalidate_t491.py`
`c9b0cdfbd1cf128e45570c56e583bd0fed17c93e0929a5055fbc85b041fb2bfa`.

## Diff summary (`git diff --stat`: 2 files, +81/−9)

Guard (key hunks only — daemon killall argv + comments):

```diff
-otherwise SIGTERMs only the macOS PTP holders `icdd` and `ptpcamerad`
-(launchd KeepAlive respawns `icdd` ~1 s after SIGTERM...
-  * No sudo, no SIGKILL on daemons, exact process names only.
+repeatedly SIGKILLs only ... (T-493/Failure X129: `ptpcamerad`
+ignores SIGTERM; launchd KeepAlive respawns `icdd` ~1 s after a kill...
+  * No sudo; SIGKILL (`killall -KILL`) to the two exact daemon names only...
 def default_killall_fn(names, timeout_s=2.0, runner=None):
-    """SIGTERM each named process (exact names only, never sudo/SIGKILL).
-    Nonzero exits mean "process not running" and are ignored.
+    """SIGKILL each named daemon (exact names only, never sudo).
+    ... Nonzero `killall` exits are ignored: with a 0.1 s loop the
+    process may already be absent (or already killed this tick)...
     run(
-            ["/usr/bin/killall", "-TERM", name],
+            ["/usr/bin/killall", "-KILL", name],
```

Nothing else in the guard changed: CLI, `run_guard` rc/timeout/KI/
error logic, log/console path rules, `WRAPPER_SHA256`, Suppressor
defaults (`interval_s=0.1`, `names=("icdd","ptpcamerad")`,
`killall_timeout_s=2.0`), and the child-group termination
(SIGTERM → grace → SIGKILL via `killpg`) are untouched.

Smoke (+66/−1 net lines):

```diff
+import subprocess
+import time
+DEFAULT_SETTLE_S = 0.3
+DAEMON_NAMES = ("icdd", "ptpcamerad")
+PGREP_PATH = "/usr/bin/pgrep"  # verified with `command -v pgrep` (T-493)
+
+def _valid_settle(settle_s): ... finite numeric >= 0, bool/str rejected
+
+def _default_daemon_check(names=DAEMON_NAMES, runner=None):
+    # `/usr/bin/pgrep -x <name>`; exit 0 = alive; runner errors propagate
+
 def run_smoke(..., hash_map=None,
+              settle_s=DEFAULT_SETTLE_S, sleep_fn=None, daemon_check_fn=None):
+    if not _valid_settle(settle_s):
+        print(f"SMOKE PIN FAIL: invalid settle_s ..."); return 2
     ...
             with suppressor_factory():
+                sleep_fn(settle_s)
+                busy = list(daemon_check_fn())
+                if busy:
+                    log(f"SMOKE PRE-LINK REFUSAL: daemons still present "
+                        f"after {settle_s} s SIGKILL settle: "
+                        f"{', '.join(busy)} (zero USB touched)")
+                    return 1
+                log("SMOKE PRE-LINK DAEMONS QUIET: icdd and ptpcamerad "
+                    "absent after SIGKILL settle")
                 driver = load_driver_fn()
```

The refusal `return 1` sits directly inside `with
suppressor_factory():` (inside the timer context), so the
suppressor stops/joins cleanly on unwind, no `SMOKE FAIL` line is
emitted, `load_driver_fn()` is never called, and zero USB is
touched. CLI `--log`/optional `--timeout` unchanged; the four
`PINNED_SHA256` entries unchanged; T-491 teardown-gate behavior
unchanged (`fatal_close_errs or tstate["expired"]`, NOTE-only
non-timeout `close_session` semantics preserved).

## Tests

New focused suite (offline fakes only; injected runner/killall/
suppressor/sleep/daemon-check):

```
$ /usr/local/bin/python3 -B tests/t493_guard_smoke_delta.py
T493 SUMMARY: 39 PASS, 0 FAIL   (exit 0)
```

Covering: exact `-KILL` argv order/kwargs (timeout 2.0, `check=False`,
no shell/sudo/`-9`/`-m`/`-TERM`); Suppressor defaults unchanged +
loop/stop lifecycle; guard rc passthrough (0, 7), timeout 99 with
group SIGTERM→SIGKILL, KeyboardInterrupt 130, internal error 98,
console `'x'` exclusivity, log traversal refusal; smoke
`settle_s` default 0.3 signature; call order
`sup_enter → sleep(0.3) → daemon_check → load_driver`;
busy refusals for `["ptpcamerad"]` and `["icdd","ptpcamerad"]`
(rc 1, suppressor exited, loader never called, exact refusal line
in canonical log, no `SMOKE FAIL`/`reconnect:`/`OpenSession OK`);
quiet happy path (QUIET before reconnect, PASS at rc 0);
`driver.guard` False still rc 1; T-491 close-window expiry still
rc 1; invalid `settle_s` (−0.1, nan, inf, `"0.3"`, None, True) → rc 2
before suppressor entry; AST clean both scripts; all hard pins and
frozen test SHAs unchanged.

Frozen historical suite, run read-only for the record:

```
$ /usr/local/bin/python3 -B tests/t489-selftest.py
SUMMARY: 43 PASS, 9 FAIL   (exit 1)
```

The 9 failures are **by-design consequences of this delta**, not
regressions in frozen behavior — enumerated honestly (this is more
than the single `-TERM` argv assertion):

1. `default killall exact argv+names only` and `default killall
   never sudo/SIGKILL` — assert the old `-TERM` argv / no-`-KILL`
   property, intentionally superseded by `-KILL` (Failure X129).
2. Seven smoke-orchestration checks (`smoke clean path…`, `smoke
   clean call order exact`, `smoke Link retries=1…`, `smoke guard
   False…`, `smoke reconnect exception…`, `smoke TimeoutError…`,
   `smoke close exception…`) — the frozen fakes inject no
   `daemon_check_fn`/`sleep_fn`, so the new defaults run a **real**
   0.3 s sleep + real `pgrep -x`, find both live daemons (the fake
   suppressor kills nothing real), and correctly refuse pre-link
   with rc 1 before the fake driver loads. Order observed:
   `[]` (empty). With the daemons genuinely absent those seven
   would pass; `icdd` KeepAlive makes that transient-only. The
   new t493 suite injects fakes for exactly this seam and is green.

`tests/t490_revalidate_t491.py` was not edited or run (it pins the
superseded T-491 SHAs/`-TERM` semantics; expected historical
mismatch by design).

## Host-only live suppression verification (no USB/camera)

Inline script (not committed), `/usr/local/bin/python3 -B`, importing
the updated `Suppressor`, asserting no `04cb` in profiler output
(empty output — see caveat above), then `with Suppressor():`,
0.3 s settle check, ~50 ms sampling for 1.0 s, clean exit, +2 s
post-teardown sample. Exact observations:

```
USB_PROFILER_LEN=0 HAS_04CB=False
INIT_PIDS={'ptpcamerad': [35130], 'icdd': [33688]}
SETTLE_0.3S_CHECK={'t': 0.304, 'ptpcamerad': [], 'icdd': []}
SUPPRESSOR alive_inside_end=True pass_count=11 killall_calls=11 errors=0 alive_after_exit=False thread_alive=False
SAMPLES ptpcamerad: total=13 absent=11 present=2 distinct_pids_seen=[35620] initial_pids_present_in_samples=[]
SAMPLES icdd: total=13 absent=13 present=0 distinct_pids_seen=[] initial_pids_present_in_samples=[]
POST_TEARDOWN_2S_PIDS={'ptpcamerad': [], 'icdd': []}
LIVE_CHECK_DONE   (exit 0)
```

Reading, without embellishment:

- The resident `ptpcamerad` PID **35130 died** and never reappeared
  in any sample (SIGTERM could not do this — Failure X129).
  `icdd` PID 33688 likewise died and never reappeared in-window.
- At the 0.3 s settle check (mirroring the smoke's pre-link check)
  **both daemons were absent**.
- `ptpcamerad` **respawned once during the loop** as new PID 35620
  (present in 2 of 13 samples, absent in 11): Mach on-demand
  relaunch happened in-window despite the 0.1 s loop — exactly the
  race the pre-link check + continuous loop exist to bound. The
  respawn was killed again by subsequent loop ticks (absent in the
  majority/end samples).
- `icdd` showed **no respawn within the 1.3 s sampled window**
  (absent 13/13) and neither daemon had respawned by +2 s after
  teardown (post-teardown sample both absent) — loop stop is clean
  (`is_alive()` False, thread dead) and respawn (whenever launchd/
  Mach next triggers it) is post-teardown behavior, not a leak.
- Suppressor recorded 11 passes / 11 killall calls / 0 errors
  (each pass signals both names; nonzero killall rc when a daemon
  is already absent is ignored by design).

(Command note: the sampling loop's effective period exceeded 50 ms
because each sample spawns two `pgrep` processes; 13 samples were
taken over the ~1.0 s window.)

## Residual risks / unknowns for validator and critic

1. **Mach respawn between settle check and mid-session reconnect.**
   Observed live once in-window. The 0.1 s loop bounds the window;
   a respawn that re-acquires the interface in the milliseconds
   before a `link.reconnect` `0x1002` could still EACCES that leg.
   The wrapper/driver retry budget is the backstop; S0 will show it.
2. **`killall` rc is swallowed.** A permission/logic failure of
   killall itself is indistinguishable from "already absent" in
   the loop; the smoke's pgrep quiet check is the independent
   witness, and the guard relies on child rc. Post-X129 evidence
   says user-space `-KILL` works on this host.
3. **Pre-link check is point-in-time.** Quiet at settle does not
   guarantee quiet at `+ε`; conversely a busy refusal is fail-safe
   (rc 1, zero USB) and simply requires re-running S0.
4. **User SIGKILL on own daemons** is reversible (launchd/Mach
   respawn after teardown — both daemons were still absent at
   +2 s in this check; respawn is demand-driven and may lag).
   Nothing persistent is configured or damaged.
5. Frozen T-489/T-490/T-491 suites now mismatch by design
   (43/52 on t489-selftest; t490 suite pins superseded SHAs).
   The Rev 2 plan/go must pin the **new** guard/smoke SHAs above
   (T-490 F4 plan constraint) and not reuse frozen-suite greens
   as evidence for this delta.
6. `system_profiler` returned no output in this context (see
   caveat); live S0 remains the only proof that EACCES is dead
   at the camera.
