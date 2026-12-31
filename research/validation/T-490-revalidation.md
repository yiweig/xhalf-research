# T-490 follow-up re-validation — T-491 smoke-only delta (fresh code)

**Task:** Linear T-490 / XHF-743 follow-up re-validation of the T-489/T-491
Rev 2 host scripts after T-491 (`scripts/patches/T-491-smoke-delta.md`).
**Reviewed base/current commit:** `204e0cf6c7ccfb62bd48bd8bfcec3b157f99317f`
(T-491 delta report commit; `origin/main` at validation start).
**T-491 smoke source commit reviewed:**
`4bb814ea72a0751d36e603146e2acf8619d89b64` (full commit; verified with
`git show 4bb814ea...:scripts/patches/t489_ptp_smoke.py`).
**Prior T-490 validation commit:** `bd62fa61c6e68897e1131c6a0773f921603e4f78`
(also the parent of the T-491 smoke commit; its smoke source is the old
`2f51dc6fa403473e82fa66e3a1e9a5ef1b2744b04142448471d1caec47615f98`).
**Date:** 2026-12-31.
**Roles:** validator wrote only this report and
`tests/t490_revalidate_t491.py`; `research/validation/T-490.md`,
`tests/t490_validate_guard_smoke.py`, the T-489/T-491 sources and the frozen
self-test were not edited; Linear was not written to; no camera, USB, real
daemon, real `killall` or real process signal was touched. This report cannot
contain its own commit SHA; the lead's handoff carries the commit SHA and the
GitHub URL.

## What was NOT emulated or tested

- **No live camera, USB, or host-daemon interaction whatsoever.** The
  guard's real `subprocess.Popen` wrapper spawn, the real `/usr/bin/killall`
  execution, the default `Suppressor()` and the smoke's real `Link` /
  `PtpUsb` USB open/session/close were never run. Every orchestration test
  used fake `Popen`/child/`killpg`/`killall_fn`/`Suppressor`/`Link`/driver
  and temporary staged repo roots. The frozen
  `tests/t489-selftest.py` was run once via a `-B` subprocess as **secondary
  corroboration only** (not sole proof).
- **macOS launchd respawn timing and real exclusivity are LIVE-ONLY.**
  Whether a 0.1 s user `killall -TERM` loop truly holds both `icdd` (launchd
  KeepAlive) and `ptpcamerad` off the real `04cb:030a` interface across the
  wrapper's internal USB port resets is not measurable offline. At best it
  is partially proven by S0 on the normal `USB` screen; it is **not** tested
  on refusal-screen internal swap reconnects (A1→A3 style reconnects).
- **Native pyusb/libusb bulk-read blocking past Python
  `signal.setitimer(ITIMER_REAL)` SIGALRM is not emulated.** The SIGALRM
  handler (and T-491's `state["expired"] = True`) is only observable when
  Python delivers the signal; a native read blocking inside libusb can defer
  delivery. The outer host subprocess 180 s timeout is the hard backstop;
  the smoke's 120 s budget is not a hard real-time kill.
- **Refusal-screen `USB` PTP object enumeration** (which objects the camera
  exposes in that screen state) was not tested; the `.brn` guard's
  format-filtered blind spot remains.
- **Driver `Link.reconnect` behaviour on live `0x201E` (session already
  open)** and the real one-port-reset/reconnect behaviour of `retries=1`
  were not tested live.
- **Enormous finite `--timeout` (e.g. `1e300`) is an accepted unmodeled CLI
  edge.** It passes `_valid_timeout` (finite positive) but `setitimer` raises
  `OverflowError`, which `_time_limit` catches: the previous handler is
  restored, but **no budget is armed** and the smoke would run unarmed. The
  Rev 2 CLI never passes `--timeout` (uses default 120 s); this was verified
  as a residual note, not exercised with a real blocking body.
- **Real `PtpUsb` / `dispose_resources` / USB endpoint behaviour**, the pinned
  wrapper's own live behaviour, the signed candidate and stock images, and
  the camera firmware were not exercised or modified. Pinned files/images
  were read/hashed only.
- **Residual AST boundary (T-491 scope):** subscript / `globals()` writes to
  `SESSION_APPROVED` (e.g. `globals()["SESSION_APPROVED"] = True`) still pass
  `check_driver_ast`, as do other non-`Name` binding forms the AST does not
  model. The SHA-256 pins of wrapper/driver are the actual byte gate; the
  pinned wrapper calls `D.real_run(...)` directly and never reads
  `SESSION_APPROVED` / `GO_REQUIRED`.
- **No live S0/A3 run and no deployment**; deployment remains the owner's
  step after the plan/go gates.

## Verdict

**PASS** on the exact artifacts below for the **Rev 2 plan's S0 + A3 usage**
under the stated CLI constraints:

- Guard: `t489_usb_exclusivity_guard.py <log_rel> <console_rel>` exactly
  **two positional arguments**, no third `timeout_s` argument (default
  3600 s).
- Smoke: `t489_ptp_smoke.py --log <log_rel>` with the **default**
  `--timeout 120` never overridden, plus the outer **180 s** host subprocess
  timeout, the `s0-gate-checker` 4-part predicate on the captured canonical
  log + console stdout, and the plan's strict S0 branches (any STOP
  condition honoured before pressing OK).

All required re-validation claims were independently reproduced with fresh
code on the new smoke source: **195 PASS / 0 FAIL**, **6/6 source mutants
caught**, **6/6 S0-gate mutants rejected**, **4/4 S0-gate clauses proven
necessary**. The lead-adjudicated T-491 contracts all hold: F1 teardown
fail-open is closed (including internal-swallow via `tstate["expired"]`),
F2 required AST forms fail closed, F3 invalid timeouts refuse before
suppressor/driver/USB, and the unit-level non-timeout `close_session`
`RuntimeError` result (`rc=0` + `SMOKE NOTE`) is rejected by the live S0
gate predicate. The frozen self-test is `SUMMARY: 52 PASS, 0 FAIL` (exit 0,
secondary). All 11 pinned/reference files and images are byte-identical
before and after; no new `.pyc` files were produced.

No blocking findings were found for the stated usage. Plan/go conditions:
(1) record and verify **both** T-489/Host script SHA-256 values (guard
`b220b460...b319`, smoke `e8362787...eefb`) because neither script self-pins
or pins the other (F4); (2) keep the outer 180 s timeout and apply the
4-part S0 gate; treat any `SMOKE NOTE`, `SMOKE FAIL`, `CloseSession
best-effort failed`, absent `CloseSession -> 0x2001`, timeout/overrun, or
outer-timeout hit as STOP before pressing OK; (3) do not pass `--timeout`
overrides (use defaults only); (4) live-only unknowns above remain to be
watched at S0/A3.

## Artifact identity

| Path | Bytes | SHA-256 | Status |
|---|---:|---|---|
| `scripts/patches/t489_usb_exclusivity_guard.py` | 13765 | `b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319` | unchanged (T-489) |
| `scripts/patches/t489_ptp_smoke.py` | 15235 | `e83627877f2da271304cd774556bf2e8bd9086ea81ef6c8a84bfa0a069d9eefb` | NEW (T-491 @ `4bb814ea...`) |
| `scripts/patches/t489_ptp_smoke.py` prior | 10631 | `2f51dc6fa403473e82fa66e3a1e9a5ef1b2744b04142448471d1caec47615f98` | verified at `bd62fa6` (parent of T-491 smoke commit) |
| `tests/t489-selftest.py` | 22901 | `92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335` | unchanged, frozen |
| `scripts/patches/t443_live_wrapper.py` | — | `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` | unchanged, pinned |
| `scripts/patches/t443_session_driver.py` | — | `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` | unchanged, pinned |
| `tools/h12/sidc-payload.py` | — | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` | unchanged, pinned |
| `tools/h12/sidc-write.py` | — | `136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c` | unchanged, pinned |
| `build/images/t482-v1v3-proving-signed.dat` | — | `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` | unchanged, pinned |
| `firmware/original/2.00/FPUPDATE.DAT` | — | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | unchanged, hashed/read only |
| `research/validation/T-490.md` | — | `850f4491a23cfebb2da3c06018d68542c0e29b300a85060fcb50ed3d313a9b0a` | unchanged (immutable prior report) |
| `tests/t490_validate_guard_smoke.py` | — | `388cf92f9692e8ce61991682236a0401db8f6b74badca17da5cf95cb7d343710` | unchanged (immutable prior test) |
| `tests/t490_revalidate_t491.py` | 114037 | `c9b0cdfbd1cf128e45570c56e583bd0fed17c93e0929a5055fbc85b041fb2bfa` | NEW (this validation) |

`tests/t490_revalidate_t491.py` asserts all 11 pinned/reference SHA-256
values **before** dynamic file-path import of the two scripts from current
disk (canonical `sys.modules` names, `sys.dont_write_bytecode = True`,
`-B`), and re-hashes all 11 at the end. No new `.pyc` files appeared under
`scripts/patches`, `tools/h12` or `tests`.

## Reproduction

Exact command (from the repo root, fresh process):

```
/usr/local/bin/python3 -B tests/t490_revalidate_t491.py
```

Observed (exit 0):

```
T490 SUMMARY: 195 PASS, 0 FAIL
T490 MUTANTS: 6/6 source mutants caught
T490 S0-GATE MUTANTS: 6/6 rejected
T490 S0 NON-VACUITY: 4/4 clauses necessary
```

Secondary corroboration only (run inside the suite as
`subprocess.run(["/usr/local/bin/python3", "-B",
"tests/t489-selftest.py"], cwd=REPO, timeout=180)`):

```
SUMMARY: 52 PASS, 0 FAIL      (exit 0)
```

`git status --porcelain` before commit shows only the two allowed new files
(`tests/t490_revalidate_t491.py`, `research/validation/T-490-revalidation.md`);
the suite checks that no other status entry exists.

## Claim results (fresh-code revalidation of the T-489 baseline + T-491 delta)

| Claim / scope | Result | Independent evidence (T-490-revalidation suite) |
|---|---|---|
| Startup SHA-256 assertion before dynamic import; no USB/driver side effects; no new `.pyc` | **PASS** | Z0: 11/11 hashes asserted before load, `guard` then `smoke` loaded by file path; `usb`/`t443_session_driver` absent from `sys.modules`; pre/post `.pyc` snapshot equal |
| Guard A1–A3: suppressor runs for the **entire** child lifetime (covers internal reconnects), pre-clean before spawn, exact daemon/signal discipline | **PASS** | A1: fake child waits until ≥6 post-spawn killall passes while suppressor thread alive; mutant inserting `suppressor.stop()` before `child.wait` fails the assertion (source mutant 1/6); A3 default `settle_s=0.3` pass before Popen; A2 monkeypatched default path records exactly `/usr/bin/killall -TERM icdd` and `-TERM ptpcamerad` with `DEVNULL`, `timeout=2.0`, `check=False`, no sudo/SIGKILL; mutant dropping `ptpcamerad` caught (source mutant 2/6) |
| Guard A4–A6: teardown on rc 0/1/5/−15, timeout (TERM→grace→KILL, reap; poll-exit no killpg; poll-raise fallback), KeyboardInterrupt 130, wait exception 98, popen exception 98, settle exception 98; spawn once; exact child argv/cwd/stderr/start_new_session/console handle; header preserved; `WRAPPER_RC=` logged | **PASS** | All branches observed exactly as in T-490; `sys.exit(-15)` → shell 241 (nonzero) noted; console handle opened fresh and closed; canonical header byte-prefix intact |
| Guard A7–A8: all pre-spawn refusals exit 2 with 0 spawn/suppressor/killall (wrapper SHA/missing, log missing/empty/traversal/absolute/outside, console exists/traversal/absolute/outside/dir, log+console symlink escapes); path/address mutants; CLI positional 2/3 args default 3600 | **PASS** | All refusal cases observed; symlink escape outside refused and outside untouched; intra-logs symlink accepted; APFS case-variant refused (safe over-strict note); A8 `main([log,con])` default `timeout_s=3600` int, bad argc / bad float → 2 without run_guard; `inf` OverflowError note, `nan` → 2 |
| Smoke B1 pins: real repo checks pass; 4 SHA mutants + 6 driver-AST mutants exit 2 before load_driver/suppressor/Link; F2 required AST strictness | **PASS** | `check_pins(REPO)==[]`; each of wrapper/driver/sidc-payload/sidc-write tamper exits 2 with zero stack events, header preserved; AST mutants (`SESSION_APPROVED=True`, duplicate False+True, True+False, `GO_REQUIRED` changed/non-constant, `SESSION_APPROVED` non-constant) exit 2; exact `_record` semantics verified separately (see F2 row) |
| Smoke B2: exact orchestration order, `Link(retries=1)`, `reconnect`→`guard`→`close_session`→`close`, suppressor covers body, guard False/raise + reconnect Errno-13 + guard-raise close & exit 1, no unexpected Link ops, exact PASS line, header preserved | **PASS** | Events exactly `suppressor_enter → load_driver → load_module → load_writer → Link → ZpLinkIO → reconnect("pre-A0 read-only smoke test") → guard → close_session → close → suppressor_exit`; Link kwargs exactly `{factory, port_reset, log_fn, retries:1}`; retries=3 mutant fails assertion (source mutant 3/6); failure paths still call both closes and stop suppressor; PASS line appended after header |
| Smoke B2/T-491 close contract: `close()` error fatal; non-timeout `close_session` `RuntimeError` unit rc=0 + NOTE allowed; `close_session` TimeoutError fatal | **PASS** | `close_exc=RuntimeError` and `TimeoutError` → rc=1, `SMOKE FAIL: RuntimeError: smoke teardown not clean`, NO PASS, `close` attempted after `close_session`; non-timeout `close_session` `RuntimeError` → unit rc=0, `SMOKE NOTE`, PASS, close attempted, no 0x2001 reply; rejected by live S0 gate (both halves below) |
| T-491/F1 (T-490 Medium) teardown timeout fail-open closed | **PASS** | Variant A direct `close_session` `TimeoutError` → rc=1, NO PASS, close called; Variant B real main-thread SIGALRM 0.05 s with fake `close_session` swallowing `TimeoutError` internally (`try: sleep(0.3) except Exception: pass`) **3/3 runs** → rc=1, `budget_expired=True`, `fatal_close_errors=[]`, `SMOKE FAIL`, NO PASS, `close()` called, suppressor stopped, previous SIGALRM handler restored and itimer 0; Variant C timer in `close()` swallowed internally → rc=1 via expired flag, close called, handler restored; end-to-end timeout in `guard` → rc=1, closes called, handler restored; timeout in `close_session` (not swallowed) → fatal via `TimeoutError` |
| T-491/F2 required AST regressions | **PASS** (with documented T-491 residual) | `SESSION_APPROVED = 0` fails identity check (`['<non-False>']`); `SESSION_APPROVED: bool = False` alongside `= False` fails (length 2 marker `[False, '<non-False>']`); `SESSION_APPROVED |= False` alongside fails; `SESSION_APPROVED: bool = True` fails; `GO_REQUIRED` AnnAssign alongside fails (`<annassign>`); `del SESSION_APPROVED` fails; each via `check_driver_ast` **and** full `run_smoke` rc=2 with zero loader/suppressor/Link; real repo driver AST passes. Residual: subscript `globals()["SESSION_APPROVED"] = True` still passes AST (outside T-491 scope; SHA pins byte gate) — recorded NOTE |
| T-491/F3 timeout validation | **PASS** | `run_smoke` with `timeout_s` `0`, `-1`, `nan`, `inf` → rc=2, zero suppressor/load_driver/Link events, log untouched (canonical header only); `main --timeout nan|inf|0|-1` → rc=2 with `run_smoke` never called; `main --log x` uses default `timeout_s=120` int; `_time_limit` invalid `0/-1/-5/nan/inf/"x"/True` → `ValueError` before any handler/timer install (sentinel handler and itimer untouched); `_time_limit` sets `expired=True` before raising and restores handler even when `setitimer(1e300)` overflows; `timeout_s=None` internal seam still clean rc=0 |
| Smoke B4 static/primary PTP contract | **PASS** | Fresh smoke AST: no forbidden calls `{write16,read16,trigger,arm,run_round,real_run,cmd,write}`, no `0x1021..0x1027` literal, link calls `{reconnect,close_session,close}`, driver `{guard,_load_module}`, mod `{_load_writer,Link,_ZpLinkIO}`, writer none; injected negative control detected; primary `sidc-payload.py`: `OP_OPEN=0x1002`, `Link._open` one `p.cmd(OP_OPEN,[1])` + `read_reply`, `reconnect` one `self._open`, whitelist exactly `(0x1007,0x1008)` + raise, `brn_guard` only 0x1007/0x1008 via `cmd_data`; primary `sidc-write.py`: `close_session` sends `0x1014`, reads reply, logs `f'CloseSession -> {code:#06x}'`, catches Exception best-effort; `close` calls `dispose_resources`; `Link.close_session` calls `p.close_session()` with best-effort log; `driver.guard` delegates `mod.brn_guard(io, print_fn)`; wrapper calls `D.real_run(...)` directly, never reads SESSION_APPROVED/GO_REQUIRED; mutants whitelist `+0x1027`, `OP_OPEN→0x1027`, `close_session 0x1014→0x1027` caught (source mutants 4–6/6) |
| S0 gate predicate (verbatim 4 clauses) on realistic clean output | **PASS** | Clean fake stack emits `OpenSession OK`, `BRN GUARD: PASS`, exact PASS line in canonical log; `[12:34:56] CloseSession -> 0x2001` appears in console stdout capture and **not** in canonical log (matches `sidc-write.log` stdout-only source); `f"{0x2001:#06x}" == "0x2001"`; all 4 clauses PASS |
| S0 gate mutants (≥6) + unit-level RuntimeError rejection + non-vacuity | **PASS** | Mutants (i) `0x200a` → clause 3 only; (ii) reply line absent → clause 3 only; (iii) `SMOKE NOTE` present despite PASS → clause 4 only; (iv) `CloseSession best-effort failed` → clause 4 only; (v) `BRN GUARD: PASS` absent → clause 2 only; (vi) exact PASS line absent → clause 1 only; all rejected (6/6); unit-level non-timeout `close_session` `RuntimeError` output (rc 0 + NOTE + PASS, no 0x2001) rejected by clauses 3 and 4; dropping each of the 4 clauses individually lets the weakened checker PASS the corresponding mutant while still rejecting another mutant (4/4 clauses necessary) |
| Frozen engineer self-test (secondary only) + final re-hashes + clean tree | **PASS** | `/usr/local/bin/python3 -B tests/t489-selftest.py` exit 0, `SUMMARY: 52 PASS, 0 FAIL`; all 11 pinned/prior files/images hashed byte-identical at start and end; T-491 commit `4bb814ea...` source hash matches `e8362787...`, parent `bd62fa6` matches old `2f51dc6f...`; no new `.pyc`; `git status` only the two allowed new files before commit |

## Findings and adjudications

### T-490 F1 (Medium) — **CLOSED / fixed by T-491** (no remaining fail-open when the handler runs)

The T-491 root fix is real and independently exercised: `_time_limit` yields
a mutable state dict and its SIGALRM `_handler` sets `state["expired"] = True`
**before** raising; `run_smoke` only sets `passed = True` after both closes
and the teardown gate (`fatal_close_errs or tstate["expired"]` raises
`RuntimeError` naming `budget_expired` and both close lists). In particular:

- **Variant B (internal swallow):** fake `close_session` executed
  `try: time.sleep(0.3) except Exception: pass` under a real 0.05 s
  main-thread SIGALRM budget — 3/3 runs returned **1**, logged `SMOKE FAIL:
  RuntimeError: smoke teardown not clean: budget_expired=True
  fatal_close_errors=[] ...`, never logged `SMOKE PASS`, still called
  `close()`, balanced the suppressor, and restored the previous SIGALRM
  handler plus disarmed the itimer.
- **Variant C:** swallowed expiry inside `close()` likewise returns 1 via the
  expired flag.
- **Variant A:** direct `close_session` `TimeoutError` returns 1 via the
  fatal-close classification; `close()` is still attempted.
- **Residual (not a Rev 2 blocker):** signal delivery is still Python-level
  (native libusb blocking can defer SIGALRM; outer 180 s host timeout is the
  hard backstop) and the huge finite `1e300` timeout silently leaves the
  budget unarmed after caught `OverflowError` (never used by the Rev 2 CLI,
  which passes no `--timeout`).

### T-490 F2 (Low) — **fixed for required forms; residual documented**

- `SESSION_APPROVED = 0` now fails (`value is False` identity; observed
  failure `['<non-False>']`), and `AnnAssign`, `AugAssign`, `Delete` name
  bindings are recorded and make the exact-`[False]` check fail. Each
  required mutant exited 2 in `run_smoke` before loader/suppressor/Link.
- **Message detail (Low/Info, not blocking):** `_record` collapses every
  non-False `SESSION_APPROVED` value to `"<non-False>"`, so the failure text
  for `SESSION_APPROVED: bool = False` / `|= False` / `del` shows
  `[False, '<non-False>']` rather than the specific `<annassign>` /
  `<augassign>` / `<delete>` marker; detection is still proven by the
  length-2 list and rc=2. Tests were adapted honestly to this exact output.
- **Residual (outside T-491 scope):** subscript/`globals()` writes still pass
  the AST gate (confirmed). The SHA-256 pins of wrapper/driver are the byte
  gate, and the pinned wrapper calls `D.real_run(...)` directly and never
  reads `SESSION_APPROVED`/`GO_REQUIRED`; the AST check is a provenance
  indicator, not the execution gate.

### T-490 F3 (Low) — **smoke half fixed; guard/1e300 edges remain as noted**

- `_valid_timeout` rejects `0`, negatives, `nan`, `inf`, bool and non-numeric
  values; `run_smoke` validates before the suppressor/driver/Link; `main`
  validates `--timeout` immediately (rc=2, `run_smoke` never called); invalid
  `_time_limit` budgets raise `ValueError` before installing anything, and
  handler restoration is tracked separately from timer arming.
- Guard `main` with `--timeout inf` still raises uncaught `OverflowError`
  (`t489_usb_exclusivity_guard.py`, unchanged; Rev 2 never passes a third
  guard argument, default 3600 used). `_time_limit(1e300)` catches the
  `setitimer` overflow and restores the handler but leaves no budget armed;
  accepted because the Rev 2 CLI uses the default 120 s.

### F4 (Plan constraint, unchanged) — pin both scripts in the plan/go

Smoke imports `Suppressor` from the guard at import time, but its
`PINNED_SHA256` covers only wrapper/driver/sidc-payload/sidc-write; the
guard pins only the wrapper; neither script self-pins or pins the other.
The Rev 2 plan/go must record and verify both:
`t489_usb_exclusivity_guard.py` SHA-256
`b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319` and
`t489_ptp_smoke.py` SHA-256
`e83627877f2da271304cd774556bf2e8bd9086ea81ef6c8a84bfa0a069d9eefb`
(the suite asserts both at startup and final re-hash).

### T-490 F5/F6/F7 notes (carried forward; addressed or unchanged)

- **F5 (wording / live gate):** the exact `SMOKE PASS: OpenSession + BRN
  GUARD PASS + CloseSession/USB close clean` line does not by itself prove a
  `0x2001` CloseSession reply: `PtpUsb.close_session` is best-effort and
  logs the reply via `sidc-write.log` to **stdout only**; a non-timeout
  `close_session` `RuntimeError` still produces unit-level `rc=0` + `SMOKE
  NOTE` (lead-adjudicated, frozen selftest pins it). The Rev 2 live S0 gate
  4-part predicate on canonical log + captured console closes this: clean
  output passes, and the unit-level RuntimeError output is rejected (clauses
  3 and 4). A clean PASS line alone must not be used without the gate.
- **F6 (suppressor visibility/pre-clean):** unchanged guard logs first
  killall error per type via default `print` to stdout (not canonical log)
  and uses fixed `settle_s=0.3` pre-clean, not a pass-count barrier; capture
  guard stdout and keep the outer timeout. Not altered by T-491.
- **F7 (path/pre-try notes):** unchanged; APFS case-variant refusal safe,
  intra-logs symlink accepted, console-exists refusal appended to canonical
  log after header, pre-try `stat/exists` IO errors would raise before spawn
  (still nothing spawned). Not altered by T-491.

## Required plan constraints for Rev 2 S0 + A3 (non-blocking notes)

1. Use exact CLIs: guard `t489_usb_exclusivity_guard.py <log_rel>
   <console_rel>` (two positional args only; default 3600 s); smoke
   `t489_ptp_smoke.py --log <log_rel>` (default 120 s; **no** `--timeout`
   override).
2. Hash-pin both scripts in the plan/go (F4); verify before S0 and A3 after
   copying to the camera host.
3. Keep the outer host subprocess **180 s** timeout on both guard and smoke;
   do not rely on the Python `setitimer` as a hard kill while native libusb
   reads can block (live-only).
4. Before pressing OK, apply the 4-part S0 gate verbatim on
   `log_s = open(LOGS0).read()` and `con_s = open(CONS0).read()`:
   exact SMOKE PASS line in canonical log; `BRN GUARD: PASS` in canonical
   log; `CloseSession -> 0x2001` in console stdout capture; no `SMOKE NOTE`,
   `SMOKE FAIL`, or `CloseSession best-effort failed` in console. Treat any
   failure/NOTE/overrun/outer-timeout hit/missing `0x2001` as STOP before
   pressing OK (strict S0 branches).
5. Never pass negative/NaN/infinite/`1e300` `--timeout` values; use defaults.
6. Capture and inspect guard stdout for suppressor killall errors and
   `GUARD:` lines; canonical guard log carries guard emits and `WRAPPER_RC=`
   but suppressor first-error lines go to stdout.
7. Live-only watch items at S0/A3: 0.1 s killall holding `icdd`/`ptpcamerad`
   across internal reconnects (not just S0 normal USB screen),
   refusal-screen PTP enumeration blind spot, live `0x201E` reconnect
   behaviour, and native signal deferral during blocking USB reads.

## Limitations

- All orchestration evidence is fake-only; the suite proves the scripts'
  control flow, argument construction, failure paths, fail-closed gates,
  timeout-state propagation and S0-gate predicate, not macOS launchd/USB
  behaviour. Signal tests use real local SIGALRM only inside the test
  process with fake close methods, never a real process or camera.
- The frozen self-test run is secondary corroboration only; the fresh-code
  suite is the primary evidence and does not import its harness.
- The `195 PASS` count includes mutant-catch and characterization checks and
  four non-vacuity checks; the per-claim table above is authoritative.
- `tests/t490_revalidate_t491.py` is recorded by SHA-256/size in this report
  (not self-pinned); it was run with `-B`, sets `sys.dont_write_bytecode =
  True`, loads the scripts by file path after startup SHA assertions, and
  was verified to create no new `.pyc` files. The T-490 prior report/test
  hashes were asserted at start and re-checked at end.
