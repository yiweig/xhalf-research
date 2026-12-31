# T-491 — smoke delta: F1 teardown fail-open root fix, F2 AST strictness, F3 timeout validation

Bounded delta on T-489 following independent validation T-490
(`research/validation/T-490.md` @ `bd62fa6`, 127 PASS / 0 FAIL,
conditional PASS). Only `scripts/patches/t489_ptp_smoke.py` was
modified; the guard and the frozen self-test are byte-identical
(verified before and after, below). No USB, no real daemon, no
wrapper/driver/payload/image byte was touched. All tests ran via
`/usr/local/bin/python3 -B` with fake seams only.

## What was NOT tested

- No live smoke run: real `Link`/`PtpUsb` open/close, real
  `/usr/bin/killall`, and macOS exclusivity remain live-only (as in
  T-489/T-490). The 120 s SIGALRM budget is still a Python-level
  signal, not a hard kill of a native blocked read; the F1 fix
  closes the *flag-observable* teardown window, it does not make
  signal delivery real-time inside libusb.
- Subscript/`globals()` writes to `SESSION_APPROVED` (noted in
  T-490 F2) are outside this delta's required scope (Assign /
  AnnAssign / AugAssign / Delete only); the SHA-256 pins remain the
  byte gate.

## Artifact

| File | SHA-256 | Bytes |
|---|---|---:|
| `scripts/patches/t489_ptp_smoke.py` (new) | `e83627877f2da271304cd774556bf2e8bd9086ea81ef6c8a84bfa0a069d9eefb` | 15235 |
| `scripts/patches/t489_ptp_smoke.py` (was) | `2f51dc6fa403473e82fa66e3a1e9a5ef1b2744b04142448471d1caec47615f98` | 10631 |

Unchanged (verified before and after the delta):
`scripts/patches/t489_usb_exclusivity_guard.py` =
`b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319`;
`tests/t489-selftest.py` =
`92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335`.

Commits: smoke delta =
`4bb814ea72a0751d36e603146e2acf8619d89b64`
("T-491: smoke F1 teardown fail-open root fix + F2 AST strictness +
F3 timeout validation"); this report follows in the next commit on
`main` (a report cannot contain its own commit SHA). Both commits
touch only the two files this task allows.

## Diff summary (1 file, +107 / −15)

1. **F1 (Medium) — teardown-timeout fail-open, root fix.**
   `_time_limit` now yields a mutable state dict `{"expired": False}`;
   the SIGALRM `_handler` sets `state["expired"] = True` **before**
   raising `TimeoutError`, so a budget expiry is observable even
   when a callee swallows the exception internally (pinned
   `PtpUsb.close_session` in `sidc-write.py` catches `Exception`).
   `run_smoke` no longer sets `passed = True` inside the inner
   `try`: both closes still run in `finally` (both attempted even
   if the first raises, errors recorded in `close_errs` and logged
   with the historical `SMOKE NOTE` wording), and only after the
   inner `try/finally` does the teardown gate set `passed = True` —
   solely when the budget did not expire and there are no fatal
   close errors; otherwise it raises `RuntimeError` naming
   `budget_expired` and the close-error lists, caught by the outer
   handler as `SMOKE FAIL` / exit 1. If `reconnect`/`guard` raised,
   the original exception still propagates unchanged. Fatal close
   errors are: any `close()` exception, and any `TimeoutError` from
   either close. **Deviation flagged for lead adjudication (see
   below):** a non-timeout `close_session()` exception alone
   remains NOTE-only.
   Handler restoration is now tracked separately from timer arming:
   if our SIGALRM handler was installed, `finally` disarms the
   timer and restores the previous handler even when `setitimer`
   setup itself failed (non-main-thread/no-signal safe behavior
   unchanged).
2. **F2 (Low) — driver AST gate.** `SESSION_APPROVED` now accepts
   ONLY `ast.Constant` identity `value is False`
   (`SESSION_APPROVED = 0` fails: `0 == False` but `0 is not False`);
   other values record the `<non-False>` marker, preserving the
   existing failure-message format. `ast.AnnAssign`, `ast.AugAssign`
   and `ast.Delete` name targets for `SESSION_APPROVED`/`GO_REQUIRED`
   are recorded as non-matching markers, so
   `SESSION_APPROVED: bool = False` or `SESSION_APPROVED |= False`
   alongside the pinned assignment makes the list length 2 and fails
   the exact-one check. `GO_REQUIRED` exact-string check unchanged.
3. **F3 (smoke half) — timeout validation.** New `_valid_timeout`:
   finite positive `int`/`float` (`math.isfinite`, `> 0`, `bool`
   rejected). `run_smoke` validates before the suppressor starts or
   the driver loads (`timeout_s=None` remains the tested internal
   no-timer seam — `tests/t489-selftest.py` calls `run_smoke(...,
   timeout_s=None)` — while the CLI rejects it implicitly by
   requiring a value). `main --timeout` validates immediately on
   parse: `nan`/`inf`/`0`/negative → `SMOKE PIN FAIL: bad --timeout
   ...` exit 2 before `run_smoke` is called. `_time_limit` raises
   `ValueError` for invalid budgets before installing anything, so
   it never silently disables the timer and never leaves a handler
   installed.
4. **F5 consequence.** Clean-pass wording is exact and unchanged
   (`SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB
   close clean`); no path where the budget expired, `close()`
   raised, or a close raised `TimeoutError` can return 0 or print
   it. A non-timeout `close_session()` exception prints
   `SMOKE NOTE: close_session raised ...` and does not fail the
   smoke (see deviation note).

## Deviation / conflict found and resolved (lead please adjudicate)

The task's literal F5 sentence ("any exception from
`link.close_session`/`link.close` now fails smoke") conflicts with
the equally hard boundary that the **unmodifiable** frozen
self-test must still print `52 PASS`: `tests/t489-selftest.py:508-511`
explicitly asserts rc=0 + `SMOKE NOTE: close_session raised` for a
fake `close_session` raising `RuntimeError`. Both cannot hold.
Resolution implemented: the enumerated regression cases all fail
closed (budget-expired flag; `close_session` `TimeoutError`;
`close()` `RuntimeError`), while a lone non-timeout
`close_session()` exception stays NOTE-only — matching the pinned
transport's documented best-effort/informational `CloseSession`
semantics (`Link.close_session`: "the camera refuses CloseSession
with 0x200A (informational)") and T-490's F1 evidence-to-close
(flag checked after the `with`, or `TimeoutError` re-raised; F5 in
T-490 was a Low wording item with a plan-constraint alternative).
If the lead instead wants *any* `close_session` exception to fail,
the frozen self-test expectation must be changed in a follow-up
task that is allowed to touch `tests/t489-selftest.py`.

## Test outputs (exact)

Frozen suite, unmodified:

```
$ /usr/local/bin/python3 -B tests/t489-selftest.py
SUMMARY: 52 PASS, 0 FAIL    (exit 0)
```

Inline fake-only regression script (`/usr/local/bin/python3 -B -`,
not committed) — 20 checks, all PASS, exit 0:

```
PASS: A timer-in-close swallowed internally -> rc1 FAIL no PASS close called handler restored
PASS: B close_session TimeoutError -> rc1 FAIL close still called
PASS: C close RuntimeError -> rc1 FAIL (fatal close path)
PASS: D clean -> rc0 exact PASS line
PASS: E AST zero fails
PASS: E AST annassign fails
PASS: E AST augassign fails
PASS: E AST true fails
PASS: E check_pins(=0 root) non-empty
PASS: E real repo driver AST passes
PASS: F main --timeout nan -> rc2 spy not called
PASS: F main --timeout inf -> rc2 spy not called
PASS: F main --timeout 0 -> rc2 spy not called
PASS: F main --timeout -1 -> rc2 spy not called
PASS: G _time_limit(0) ValueError + handler untouched
PASS: G _time_limit(-1) ValueError + handler untouched
PASS: G _time_limit(nan) ValueError + handler untouched
PASS: G _time_limit(inf) ValueError + handler untouched
PASS: G _time_limit('x') ValueError + handler untouched
PASS: G _time_limit(True) ValueError + handler untouched
T491-REGRESSION SUMMARY: 20 PASS, 0 FAIL
```

Case A detail: fake `close_session` does
`try: time.sleep(0.3) except Exception: pass` (simulating the pinned
transport's internal swallow) under a real 0.05 s budget →
`run_smoke` returns 1, emits `SMOKE FAIL`, never emits
`SMOKE PASS:`, still calls `close()`, suppressor enter/exit
balanced, and the previous SIGALRM handler is restored.

## Residual risks for the revalidator

1. Adjudicate the deviation above first; if literal-F5 is wanted,
   the frozen self-test needs a follow-up edit task.
2. A finite-but-enormous `--timeout` (e.g. `1e300`) passes
   validation but may exceed platform `setitimer` range: the
   `OverflowError` is caught, our handler is installed then
   restored disarmed — smoke then runs with **no** armed budget
   rather than failing. Consider an upper bound in a follow-up.
3. The expired flag only helps when the signal handler runs;
   delivery delayed inside a native blocked read (T-490 live-only
   unknown) still relies on the plan's outer host timeout.
4. AST gate still ignores subscript/`globals()` writes and
   non-`Name` rebinding forms (T-490 F2 boundary); SHA pins are
   the byte gate.
