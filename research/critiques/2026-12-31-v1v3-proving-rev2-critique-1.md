# Plan-critic critique — V1+V3 proving-session plan **Rev 2** (host USB-exclusivity guard + pre-A0 S0 smoke)

**Reviewed:** `research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md` @ **`94eb761d0222365a6ecaa13be50cb75f03dd6fc9`** (`origin/main`; working tree clean). File SHA-256 `50440329d2553f208cc307a8a67a9f118dfc86c56a52a5fe7fec22b6d0904039` equals the committed blob (`git show 94eb761…:… | shasum -a 256` identical; `git rev-parse HEAD` = `git rev-parse 94eb761…`).
**Lineage checked:** original plan @ `f4d2e13505ff085bee0f640bc861cf106845087f` (blob `4a5bb36916580cc4398518f72e8135fe6b6b9b51`; prior critic `CONVERTED READY` @ `461c030`); attempt 1 logs @ `d8ef5f7a41fe0abc19b180140c4e1b111277a148`; T-490 re-validation @ `7a0da6c8b78865d460526126bf156f3b3e23bea8`; T-491 source @ `4bb814ea72a0751d36e603146e2acf8619d89b64`.
**Task:** T-484 / XHF-736 (plan-critic gate). Offline and read-only except this file; no camera, USB, card, flash, driver or wrapper command was run; no Linear write; no `.pyc` produced.

**Verdict in one line: NOT READY — CONVERTIBLE WITH FIXES.** The host-guard/S0 architecture, the pins, the S0 pre/post partition, the wire contract and the `.brn`/no-vendor-op fences hold. Two text-only contradictions remain before this can be the plan the owner's fresh Tier-3 go names: **E1** (three new Rev 2 sentences forbid the only pre-approved wrapper retry that `R-RC1` and §13.1's own parenthetical preserve) and **E2** (the A3 "expected success" sentence puts the driver's stdout-only `session complete` line in the canonical log). No pins, scripts, payloads, addresses or camera-facing op sequence need to change; no re-validation is needed.

---

## Verification performed (offline, read-only)

- Re-hashed every pin on the plan face against the working tree: wrapper `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85`; driver `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8`; guard `b220b460d1304ca6bc24349625546ce1e8095238459008aa046c2438e474b319`; smoke `e83627877f2da271304cd774556bf2e8bd9086ea81ef6c8a84bfa0a069d9eefb`; preflight `691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d`; signed candidate `579872bb…a9a4`; stock `3c1c6629…5d68`; sidc-payload `5cc2c9b5…8e2dc3`; sidc-write `136fb9a9…2e0c`; selftest `92980bd5…2335`; slice/verify/read/sweep payloads, resigned stock, owner_pub and all supplementary pins — all match.
- `git log -- scripts/patches/t489_usb_exclusivity_guard.py` = `f2112f5` only (guard unchanged since T-489); `git show 4bb814e:scripts/patches/t489_ptp_smoke.py | shasum` = `e8362787…eefb` (T-491 changed smoke only). T-490 re-validation report exists at `7a0da6c` and records **195 PASS / 0 FAIL, 6/6 source mutants, 6/6 S0-gate mutants rejected, 4/4 clauses necessary**, with residual notes used below.
- Read the full guard (13,765 B), smoke (15,235 B), wrapper (3,932 B), the driver's `guard`/`real_run`/rc map, `Link.reconnect`/`_open`/`close_session`/`_usb_port_reset`, `brn_guard`, `_ZpLinkIO`, and `PtpUsb` open/close in `tools/h12/sidc-payload.py` / `sidc-write.py`.
- Read attempt-1 canonical + console logs @ `d8ef5f7` (EACCES at `reconnect` attempt 1/3–3/3, `t443_live_wrapper.py:80`, no `OpenSession OK`, no `real_run`), Sitting-2 log `t461-sitting2-2026-12-17.log` (refusal-state `OpenSession OK (tid 1)` l.35; `BRN GUARD: PASS … 23 enumerated card objects` l.39; `session complete` l.558; `real_run rc=0 in 13.3s` l.559), and Linear XHF-736/XHF-741 read-only.
- Diffed the original plan `f4d2e13` against Rev 2: 8 hunks only — status/lineage, §1 items 9–10, §2.3, §3.1, §3.3/Phase S0, §5's `icdd` bullet, §6 S0 rows + `R-GRD-ABN`, §12→§13. The claimed untouched blocks (top risk flag, §2.1/§2.2, §1.1–1.8, §3.2 base text, A1/A2/A4–A8, Phases B/C, §6 original rows, §7–§11) are verbatim; A0/A3 are the declared Rev 2 edits. **No wrapper retry ban was weakened**: `R-RC1`'s non-JPG/traceback stop and `R-WEDGE`'s "no second wrapper run that night" are byte-identical. The problem is the opposite — three new sentences *strengthen* the ban into a contradiction (E1).
- AST-parsed all four inline Python snippets in the S0 and A3 command blocks (three in S0, one in A3; all parse; the `OPERATOR POST-RUN` appends open the named log in append mode after rc capture; the gate checker reads `$LOGS0` and `$CONS0` and exits 0 only on all four clauses). I did **not** execute any of them against hardware.
- Verified the S0 wire contract against primary code (not plan text): `Link.reconnect(retries=1)` → `_usb_port_reset()` (`usb.core.find` + `dev.reset()` + settle) → `PtpUsb()` (`set_configuration`) → `_open()` = **one** `0x1002`; `driver.guard` = `brn_guard` = `0x1007`/`0x1008` only via `_ZpLinkIO.cmd_data` whitelist (reads only; no `read16`/`write16`, no writes); `link.close_session()` → `PtpUsb.close_session` = **one** `0x1014`, printing `CloseSession -> {code:#06x}` to stdout; `link.close()` → `dispose_resources`. **Zero `0x1027`, zero `0x1021–0x1026`, zero RAM writes** — the plan's S0 claim is accurate.

## Findings, ordered by severity

### E1 — Medium (must fix): three Rev 2 sentences forbid the only pre-approved wrapper retry, directly contradicting `R-RC1` / `R-WEDGE` and §13.1's own parenthetical

**Plan lines:** A3 failure column (l.237): "**Any child `rc != 0` … → STOP — never re-run wrapper on same boot or under this go tonight**"; `R-GRD-ABN` action (l.314): "never manually re-run guard/wrapper on same boot **or under this go tonight**"; §13.1 (l.507): "wrapper still runs **at most once per boot and at most once under this go** (the pre-committed `R-RC1` JPG-handle host-card-fix branch — which itself mandates a full power-off fresh start from A0, never a same-boot re-run — is carried verbatim and unchanged)".

**Contradicting, unchanged rows:** `R-RC1` (l.296) explicitly permits "then fresh start from A0 is permitted **once**" after a `rc=1` + `REFUSED: no JPG handle found` (a second wrapper run under the same go, after a power-off). The driver code matches: `real_run` lines 569–572 prints that exact string and returns 1; the wrapper has no try/except, so a traceback is separately `rc=1` → `R-WEDGE`, as the row states. The task's own rule for this review is "A3 wrapper at most 1 run per boot and at most 1 under go **except** the original `R-RC1` host-JPG-card-fix branch, which itself restarts from A0 cold power-off." The original plan's A3 said only "never re-run wrapper on the same boot"; the words "or under this go tonight" are a Rev 2 addition (diff hunk on A3).

**Why it must be fixed, not just noted:** after a no-JPG refusal the operator has two live instructions for the same event — A3/`R-GRD-ABN`/§13.1 say stop under this go; `R-RC1` says fix the card and start a fresh A0 once. The direction is conservative (no camera-safety exposure), but it is exactly the retry scope the owner's fresh go would authorize, and it cannot be left to interpretation in the primary live table. It also makes §13.1 internally self-contradictory.

**Suggested change (text only):** A3 failure column → "never re-run wrapper on the same boot; the only permitted retry is the unchanged `R-RC1` host-card-fix branch — power OFF, fix the card on the host (`--expect candidate` 8 PASS), fresh A0, once." `R-GRD-ABN` → same exception. §13.1 → "at most once per boot; at most two wrapper runs under this go, the second only via `R-RC1`." No script, pin or camera-side change.

### E2 — Low (must fix for a clean success read): A3's expected-success sentence places the driver's `session complete` line in the canonical log; it is stdout-only (`$CONA3`)

**Plan line:** §3.3 l.213: "Expected success: guard prints `WRAPPER_RC=0` and exits `0`, **canonical log has `real_run rc=0 in ...s` and `session complete: swap legs + re-read + double-read verified`**."

**Evidence:** the wrapper's `log` line 88 writes `real_run rc=0 in …s` and appends to `os.path.join(REPO, LOG)` (canonical); the driver's `real_run` lines 610–612 print `session complete…` through its default `print_fn=print`; the guard spawns the child with `stdout=console_handle`, `stderr=STDOUT` (guard lines 321–327). The wrapper calls `D.real_run(mod, io, link, owner_pem)` with no `print_fn`, so that line appears in `$CONA3`, **not** `$LOGA3`. The plan's own l.213 already says "child wrapper stdout/stderr goes to `$CONA3` only", making the sentence self-contradictory.

**Why it matters:** the decisive A3 criteria (`WRAPPER_RC=0`, `real_run rc=0`) are correct; but an operator who searches the canonical log for `session complete` per the stated expected success can treat a clean key-swap as incomplete. This is a misreadable outcome, not a cosmetic nit.

**Suggested change (text only):** "canonical log has `real_run rc=0 in …s`; `$CONA3` has `session complete: swap legs + re-read + double-read verified …`; pass = guard rc `0` + `real_run rc=0` + the `session complete` line in `$CONA3`."

### N1 — Low: §1.9's "refusal-state PTP object enumeration is first exercised live in Rev 2 at A3" is false

**Plan line:** §1.9 l.39. **Evidence:** Sitting-2 log `research/sessions/logs/t461-sitting2-2026-12-17.log` l.35 `OpenSession OK (tid 1)` and l.39 `BRN GUARD: PASS … 23 enumerated card objects` on the priming-refusal state; the plan's own §1.3 and Appendix B cite that precedent. **Fix:** state that Sitting-2 already enumerated 23 objects on the refusal screen; Rev 2 adds a normal-`USB`-screen enumeration at S0 and re-exercises the refusal screen at A3 under the new host guard.

### N2 — Low: §1.10 and §11/C4 overstate a host `--expect candidate` re-verification under the zero-touch default

**Plan lines:** §1.10 l.40 ("Rev 2 enforces … host `--expect candidate` re-verification with camera OFF before seating (§3.2)"); §11 C4 l.485 ("Enforced in §3.2 host full-filesystem sweep …"). **Evidence:** §3.1 l.128 makes zero-touch the default (card stays seated; the host re-sweep is optional only if the owner elects to remove it); the prior `8 PASS` was before attempt 1; §3.2 l.135 names the host sweep + owner attestation as authoritative. **Fix:** state the actual controls — prior host `8 PASS`, S0.1 normal-shooting-boot card check, S0 `brn_guard`, refreshed owner attestation — and frame the camera-OFF host re-sweep as optional (the owner's directive is "card stays seated, untouched").

### N3 — Low: §7/R-RC2's `owner_pub.pem` length branch is not "before link opens"

**Plan lines:** §7 l.321 and `R-RC2` l.297. **Evidence:** wrapper line 80 does `link.reconnect(...)`; lines 81–85 open and check `owner_pub.pem`'s 451 B. Only the hash pin is pre-link. In practice the pinned hash makes the length branch unreachable; neither branch writes to the camera. **Fix:** split "pin failure = pre-link, nothing sent" from "451-B check = post-link, host-only, no camera writes", or drop the length branch from the pre-link claim.

### N4 — Low: guard stdout and suppressor first-error lines are not captured

**Plan lines:** §3.3 l.213; A3 command l.205. **Evidence:** the guard's `Suppressor` is constructed without `log_fn` (guard lines 312–314), so its first-error lines use default `print` and go to terminal stdout only — not `$CONA3`/`$LOGA3`; T-490 F6 says to capture/inspect guard stdout. The A3 command has no redirect. **Fix:** add a separate `$GA3` capture (e.g. `2>&1 | tee "$GA3"`, never onto `$CONA3`) and require inspection of `GUARD:`/suppressor lines before proceeding.

### N5 — Low: guard-process death by SIGHUP/SIGTERM is not pre-declared

**Plan lines:** §3.3/A3, §6 `R-GRD-ABN`. **Evidence:** the guard catches `KeyboardInterrupt` (130) but installs no SIGTERM/SIGHUP handler; the child is `start_new_session=True` (guard l.326), so closing the terminal or killing the guard leaves the wrapper running with **no suppressor**. **Fix:** keep the terminal alive; if the guard process disappears without `WRAPPER_RC`/rc, treat as `R-WEDGE` (STOP, power cycle, no second guard).

### N6 — Low: §11's "recorded in full in §12 below" is dangling in Rev 2

**Plan line:** §11 l.498. Rev 2 removed §12 (the prior plan's dispositions) and has §13; the lineage line l.4 explains that §12 is history at `f4d2e13`, but l.498 still points "§12 below". **Fix:** point to the prior critique `085ac17` / conversion `30a0eff9` commits explicitly.

### N7 — Low: `R0` guard refusal (`.brn` hit) at A3 lacks the S0-style card remediation

**Plan lines:** `R-RC7`/`R-RC8`/`R-RC9`/`R-RC10` l.299 (`rc=10 R0 fail`); `R-SMOKE-GUARD` l.292 has the "do not touch card while powered on; once OFF, host full-filesystem sweep" wording. **Evidence:** `run_round` calls `guard` (driver `t437_session_driver.py` l.199/457); a `.brn` hit returns `GUARD_FAIL`, `real_run` returns 10. **Fix:** add to `R-RC10`: if the R0 failure is a `BRN GUARD: REFUSING` `.brn` hit, do not touch the card while powered on; after OFF, run the host full-filesystem sweep before any future plan.

### N8 — Low: §13.1 attributes the EACCES to both daemons as fact; the exact holder was not isolated

**Plan line:** §13.1 l.506. **Evidence:** XHF-741 says "one or both held"; attempt-1 log l.136 says "icdd … and/or ptpcamerad". **Fix:** "both were running; at least one held the interface (exact holder not isolated); the guard suppresses both."

### N9 — Low: §1.9 does not state the smoke's 120 s timer is Python-level/soft; the 180 s outer kill is the hard backstop

**Plan lines:** §1.9 l.37–39; §2.3 l.112. **Evidence:** T-490-revalidation "What was NOT emulated" (native pyusb/libusb blocking can defer SIGALRM; outer 180 s host timeout is the hard backstop). **Fix:** add one sentence; the plan's actual S0 command already keeps the outer 180 s.

### N10 — Low: line 4 says "Rev 2's critic dispositions are in §13.1"; the dispositions section is §13.4

**Plan line:** l.4; §13.4 l.534–535. **Fix:** point to §13.4.

### R1 — Optional: append the `s0-gate-checker` PASS/FAIL lines to `$LOGS0` (the rc is appended; the per-clause lines are terminal-only, making a failure diagnosis a re-run of the posted checker).
### R2 — Optional: if the owner is willing, a camera-OFF Card A `--expect candidate` re-sweep before S0 makes the `.brn`/hash control current; the default zero-touch (prior `8 PASS` + S0.1 + S0 `brn_guard` + attestation) is the fallback the owner's "card stays seated" directive selects.
### R3 — Optional: after §13.4 dispositions are written, the go must name the new final commit; either freeze `94eb761` or run a narrow conversion check on the dispositions diff (the prior `30a0eff9`/`461c030` workflow).

## The 10-point checklist

1. **Premises against the record — FINDING (E1, N1, N2, N8).** All pins, image hashes, attempt-1 facts (zero session, zero payload, zero RAM writes; `Errno 13` at `t443_live_wrapper.py:80`) and the owner's Option A directives are confirmed. No already-answered question is re-opened; the `R-PRIME`/`R-PRIME-BAD` controls are the ones already live-proven. The "NEITHER" risk and the H13 exclusion are correctly stated. The failures are the §1.9 novelty claim, the zero-touch host-re-verification overstatement and the both-daemons attribution; E1 is the retry-rule contradiction.
2. **State the experiment runs in — PASS with N1/N9.** S0 runs on the normal post-attach `USB` screen (shooting boot) and is powered OFF before A0; A3 runs on the priming-refusal `USB` state; S0.5 tests detach to shooting/playback; S0.6 powers OFF before A0; the plan honestly says S0 does not prove the internal mid-swap reconnects. The normal-screen `brn_guard`/enumeration is the live-only item S0 exists to test; the refusal-state enumeration was already live-exercised (Sitting-2).
3. **Conclusions vs evidence — FINDING (E2, N3, N8).** The S0 pass is a real open/session/`brn_guard`/close proof plus the 4-clause `0x2001` check, not a wrapper-success proof; the plan says so. The Phase B `2.00 -> 2.00` confirm is a valid V3 execution proof, bounded by the pinned parser/`NewVer` model and the host card hash, as the prior plan established. E2 is the only success-readout error; N3/N8 are attribution/location precision.
4. **Controls and observation windows — PASS.** S0 smoke 120 s inner / 180 s outer; guard 3600 s; `R-MID` 15-min no-progress; C1 optional negative control; the `.brn` host sweep + attestation + runtime guard + per-round C-3 re-guards; S0's `0x2001` check is the control the T-490 F5 note demanded. "Clean" is not claimed beyond the window.
5. **Misreadable outcomes — FINDING (E1, E2, N4, N5).** The S0 partition is otherwise exhaustive and mutually exclusive: `rc=2` pre-suppressor/pin/precondition; `rc=1`/`99`/signal pre-`OpenSession OK` → LINK; same post-`OpenSession OK` → GUARD; `rc=0` + gate `rc=1` → POSTCHECK; detach → DETACH. The outer 180 s SIGKILL returns `99` and is correctly split by the `OpenSession OK` log line; guard `rc=2` vs wrapper `rc=2` is correctly split by the child `THE INVOCATION` line; guard `98`/`99`/`130`/negative propagate to `R-GRD-ABN`. The remaining misreads are E1's retry contradiction, E2's success-line location, the uncaptured guard stdout (N4), and guard death (N5).
6. **Harness and emulator assumptions — PASS.** T-490 is offline fake-injected only; the smoke is a live read-only test, not a harness fed the expected values (no Failure X114 pattern); the unit-level non-timeout `close_session` `RuntimeError` allowance is closed by the live 4-clause predicate (clauses 3 and 4); no emulator is used for the host/daemon claim, and the plan says so.
7. **Hidden callers and runtime dispatch — PASS / N/A for the host scripts.** No "cold/unreachable/0 callers" claim rests on the function index. The guard/smoke send only the whitelisted ops; the wrapper/driver SHA pins are the byte gate; `SESSION_APPROVED=False`/`GO_REQUIRED` are unchanged and the AST check is correctly labelled secondary.
8. **Tier and rules — PASS.** Tier 3, HOLD, fresh explicit go + refreshed day-of attestation, go pinned to exact image/wrapper/driver/plan hashes, zero camera-side edits; `.brn`/`firmware*` never on a card; no vendor ops `0x1021–0x1026`; no `0x1027 [0,0x400)` writes; 3600 s kill; `SESSION_APPROVED`/`GO_REQUIRED` untouched; protected regions/CodeSentry/X125 unchanged; no suppressor/process left armed after the child exits.
9. **Failure modes and recovery — PASS with N5/N7.** The smoke is read-only; the guard/child failures are STOP; the key-swap is RAM-only and power-cycle recoverable; `R-WEDGE`/`R-RC*` map the exits; the image "NEITHER" class is at the top with no invented escape; UART §9.0/§9.2 remains gated on observed `SPBoot>` + `<computed>==8e05` + `+0x44==3f9d`; no improvised `.brn`. The guard-process-death and A3 `.brn`-hit card handling are the two gaps (N5/N7).
10. **Cost — PASS.** One batched sitting; S0 adds ~1 minute and is exactly the owner's requested pre-A0 EACCES proof; no cheaper live alternative (the attempt-1 failure was host-side; the existing capture cannot prove the fix).

## What I could not check, and why

- **No live camera/USB**: launchd respawn timing, real `killall` on this Mac, `dev.reset()`/`set_configuration` EACCES clearance, `OpenSession`/`CloseSession` replies, normal-screen vs refusal-screen `brn_guard` enumeration, and the wrapper's internal reconnects were not executed. These are the plan's stated live-only unknowns (S0/A3) and the reason S0 exists.
- **No owner attestation/card inspection**: the plan's refreshed day-of attestation and the physical card state are owner actions; I checked the prior `8 PASS` record, the host-sweep script and the `.brn` rule, not the current card.
- **No Linear writes; not all linked issues read**: XHF-736 and XHF-741 were read; the cross-task check used the plan, repo reports and issue titles. No canonical status/label/hypothesis/finding was changed.
- **No execution of T-490's suite or `flash_gate.py`**: I read the reports and verified the pinned hashes; I did not re-run the offline harness or the gate (the plan's go-time preflight re-runs both). No `.pyc` was produced.
- **The final commit after §13.4**: this verdict applies to `94eb761`. If the lead writes §13.4 dispositions into a new commit, the owner's go must name that new commit; R3 recommends the narrow conversion check on the diff (the prior workflow).

**VERDICT: NOT READY — CONVERTIBLE WITH FIXES.** Required E items: **E1** (restore the `R-RC1` exception in A3, `R-GRD-ABN` and §13.1) and **E2** (`session complete` location: `$CONA3`, not the canonical log). Both are text-only; no pin, script, payload, address, op sequence or camera-facing action changes. After they are applied and the dispositions commit is written, a narrow conversion check on the diff is sufficient; the plan is otherwise sound for the owner's fresh Tier-3 go + refreshed day-of attestation.
