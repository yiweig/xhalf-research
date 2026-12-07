# T-351 — the sink-logger session plan (route (i) §2; owner GO 2026-12-07)

**Task:** T-351 (Linear `XHF-585`) · **Author:** research lead · **Date:** 2026-12-07
**Status: PLAN PLUS VALIDATION ONLY.** No live round without the owner's explicit go plus
the day-of card attestation, the owner at the camera. The session driver is the other
T-351 artifact (the patch-engineer's, fail-closed, never run without the go); the
validation (T-352) covers the T-350 payload artifacts, this plan, and the driver together
against their sealed SHAs.

**Inputs:** the owner's direction 2026-12-07 §2 (the design brief, verbatim below where
load-bearing); the T-350 artifacts (`research/patches/T-350-sink-logger.md` @ `4aed702`,
the manifest `build/payloads/t350_manifest.json` with every offset/SHA); T-348 OUTCOME 1
(RAM persists across USB-mode exit; runbook S69, the marker carrying the result); Finding
F118 (XHF-579); checkpoint 3 §3.1 (the H12 capability and payload rules).

---

## 1. The goal, and what the round does NOT do

**Name the lever-review small-screen draw call site and the value it draws** — Finding
F118's one missing runtime fact. The sink logger records every FSIM/FILMMODE draw hit
(the caller's LR, the index/path argument, and the still slot's `+6`/`+0x5E`) into a
bounded buffer while the owner uses the camera NORMALLY — H12 only installs; the hook
slot is restored and verified before the unplug so **nothing stays armed in the
filesystem hooks during normal use**. **The camera's behaviour is unchanged** — every
trampoline runs its original instructions after logging (T-350's S4 gate: identical
outputs and side effects apart from the log write, 14/14 sinks, 203/203 gates). No flash
byte changes; a power cycle clears everything (the trampolines are RAM-only).

## 2. The artifacts being installed (T-350, sealed)

| Artifact | Size / home | SHA-256 |
|---|---|---|
| The trampoline placement image (14 stubs + handler C1/C2) | 432 B at VA `0x40E4E900` (window `0x9FE`) | `e0ac7a1c…` |
| The output image (handler C3 + the log buffer) | 416 B at VA `0x40E4EB00` (window `0xBFE`) | `a127305b…` |
| The one-shot install payload | 384 B at VA `0x40E4EF10` (the layout-B span) | `6c4a3df3…` **(supersedes `0dfcb603…` — the T-351 driver build found the payload checked/restored the hook pointer at dword index 1 while the tool's k=1 arm puts it at index 0; fixed at `156709c`, gates re-run 203/203)** |

14 sinks instrumented (the FSIM clamp `0x4043B580`, the normal-playback drawer
`0x40508FB0` + its dispatcher `0x405621D4`, the 8 review-reachable FILMMODE functions,
the generic draw shim `0x401FF348` with an FSIM/FILM path filter, the FSIM preview
`0x402294D4`, the PATORONE drawer `0x404323A4`) — exclusions with reasons in the T-350
report §1. The buffer: `0x40E4EB70`, a 16-B header (`SLOG`, count, cap 12, status) +
12×24 B records, first-N, **never wrap**, an LDREX/STREX atomic claim (re-entrant-safe),
the sentinel `0xA5C3C3A5`. The install payload's own order: counter guard → verify loop
(every sink word must equal its displaced copy — fail-closed, no patch on mismatch) →
patch loop with a per-line `DCCMVAU` → `ICIALLU`+`DSB`+`ISB` → **hook restore + verify**
→ status. The payload's refusal code `0xE0` reports and patches nothing.

**The session driver** (T-351's other half, the patch-engineer's):
`scripts/disassembly/t351_sink_logger_session.py`, SHA-256
`660dff0c2c559397fbcdafa28046fa88432bcac28b4708564e1674f4a5bd151d` @ `e2efc52`
(notes: `scripts/patches/t351_driver_notes.md`). Go string: `OWNER-GO-T351-SINKLOGGER`.
Fail-closed: `SESSION_APPROVED=False`; `--run` refused without the exact go; the `.brn`
guard before anything and after the replug (the C-3 re-guard logic mirrored, incl. the
armed-slot restore-and-stop); per-write span assertions (nothing below `0x400`, nothing
outside the cited spans, nothing past `0x10000`); manifest + artifact SHA pins
(fail-closed on mismatch); restore-first aborts; `--self-test` 11/11; `--dry-run` prints
the full 13-step sequence with no USB. It implements the T-350 §4 host sequence with raw
`Link` I/O (the T-348 pattern) because the `_ZpLinkIO` whitelist is bound to one
`MR_A` selection — every write is span-asserted instead; the validator scrutinizes
`arm()` against `go_zeropop_run.arm()` line-by-line and the install-pop's
status→counter→hook verification order.

## 3. The session protocol (the owner's §6, verbatim structure)

**Pre-flight (the owner + the host, fail-closed):** the day-of card attestation (no
`.brn` of any name; `EnablePTPAP.txt` at the root) — **on a SCRATCH card** (the owner's
direction); Image Capture and Photos quit, `icdd` stopped/clientless; the driver
fail-closed, requiring the exact go string; the `.brn` guard PASS before anything.

**Phase A — the install (the host, ~3 min, the owner watches):** write the three images +
the buffer prestate via op `0x1027` with readback-verify → **the merged-gadget publish
pop** (the tool's proven recipe: arm the k=1 slot at the APP's own `0x40002740` routine,
one zero-pop `0x1008`, restore the slot) — this publishes the host-written trampoline
code → write the install payload + the counter seed → **the install pop** (arm dword1 =
the payload entry, one `0x1008`) → read back: the payload's **status word** (1 = success),
the counter (`seed+2`, the deterministic n=2 second invocation a no-op by the payload's
guard), and **the hook slot restored to the stock worker — the payload restores it
itself and the driver verifies** → the buffer-header checkpoint (`SLOG`, count 0, cap 12,
the sentinel) printed as the install evidence. **The sink first-words are outside the
`0x1027` window — the sink verification is the payload's own fail-closed verify loop plus
the status word; the host reads only the window.** At this point NOTHING is armed: the
only resident changes are the 14 trampolines and the buffer, RAM-only.

**Phase B — the owner's arc (you, ~1 min, no host involvement):** unplug; **wait ~10 s**;
shoot one photo with **Classic Negative** as the current film sim; **wait ~10 s**; press
the film lever once (the review; the small screen will show Provia — expected); **wait
~10 s**; re-plug. The main screen's draw of the current setting (Classic Negative) is
the expected control. **If the camera hangs at any point: pull the battery** — that is
the escape; everything is volatile and the camera returns to stock on the power-up.

**Phase C — the readback (the host, ~1 min):** reconnect; the `.brn` guard again; read
the buffer via plain `0x1027` (the header + the records); decode and print each record
(seq · sink ID · CNTPCT · **the caller's LR** · the index/path argument · the packed
`+6`/`+0x5E`); classify per the pre-declared outcomes; report. The driver returns
fail-closed.

**Phase D — the clear (the owner):** power-cycle the camera. The trampolines and the
buffer are RAM-only — the power cycle returns the camera to full stock. There is no
re-flash to undo (no flash image exists in this design).

## 4. The pre-declared outcomes (the owner's §7, verbatim)

- **The lever-review hit is logged:** its caller LR names the call site. Its index/path
  plus `+6`/`+0x5E` decide the fix shape (value parsed but unused, vs never parsed).
- **Only the control draws are logged:** the review draws through an uninstrumented sink.
  Report it; no inference.
- **Nothing is logged:** treat it as an install fault or INCONCLUSIVE, not as evidence.

## 5. The failure modes (T-350 §7, carried)

RAM-only; a power cycle (or a battery pull if hung) recovers stock. The worst realistic
cases (a data-abort on a bad slot dereference; a hang from a bad patch) are volatile.
**H13 is neither needed nor applicable** (nothing persistent was written; this cannot
stop the APP before USB/PTP comes up — the trampolines install only from within an
already-running USB session). No §3.5 integrity check is disturbed (no flash byte
changes; the only hook touched is the k=1 slot, restored+verified). If the payload
refuses (status `0xE0`): the driver reports, restores the slot by RMW, and stops —
nothing patched.

## 6. The standing rules (restated; all apply)

The owner's explicit go plus the day-of card attestation (no `.brn` of any name;
`EnablePTPAP.txt` at the root, on the scratch card), the owner at the camera · no ops
`0x1021–0x1026` · no writes to window `[0x000, 0x400)` · quit Image Capture and Photos,
stop `icdd` · fail-closed drivers before and after · restore-verify · **nothing past
`0x10000`** (the trampolines patch APP code in place at `0x4022xxxx–0x4056xxxx`; the
"past 0x10000" rule governs the boot-page exploration class, not in-place APP patching —
stated here so the boundary is explicit) · **no fix work**.

## 7. What this plan does NOT do

No live run; no patch decision (the outcomes route the NEXT decision); no APP patch, no
update image, no flashing; no new film sims, aspect ratios or raw; no RawCBoot, no UART.

## 8. For the independent validator (T-352)

Validate against the sealed SHAs: (1) **the T-350 artifacts** — the STEP 0 L1 decode
from held bytes; the sole-consumer FSIM-table census; the split-handler cross-chunk
branch AND LDR-literal patching at final VAs (the builder's two patch classes — an
unpatched pool reference was caught by emulation during T-350 and is now covered;
re-derive it); the same-core D-cache argument for the buffer readback (T-350 §4's flagged
hardest paragraph); re-run `scripts/patches/t350_gates.py` (expect 203/203, deterministic
rebuilds) and spot-check one sink's patched-vs-stock trace; (2) **this plan** — the
protocol's fidelity to the owner's §6/§7 verbatim; the artifact SHAs vs the manifest;
the failure-mode statements vs T-350 §7; (3) **the driver** — its sequence vs the T-350
§4 host sequence; the arming shapes vs the validated tool's (`ZP_HOOK_OFF`/`ZP_WORKER`/
the P0b sweep/the counter seed); the fail-closed gates (the go string, the guards, the
restore-first paths, the no-write-below-0x400 assertions); `--self-test` and `--dry-run`
run clean with no USB. Return PASS/FAIL/INCONCLUSIVE per item; do not promote.

---

> **Dated addendum 2026-12-07 (the owner's GO message, two additions; neither changes
> the validated payload or the session driver — the sealed sections above stand).**

## A. The capacity classification rule (pre-declared, numeric, before the round)

**Trigger:** the buffer header's count == 12 (full).

**The rule.** Sort the records by seq; compute the consecutive CNTPCT tick deltas. The
arc's ~10 s phase spacing (the owner's unplug→shot→lever→replug gaps) makes the
phase-boundary gaps the LARGEST gaps in the sequence by construction (the intra-phase
redraw gaps are sub-second). **The lever-review phase is deemed reached only if the
records contain a review burst: a maximal run of records that (i) is separated from all
earlier records by one of the two largest gaps in the sequence, and (ii) contains at
least one hit at a review-plausible sink — ID 0 (`0x4043B580` the FSIM clamp), ID 2
(`0x405621D4` the dispatcher), ID 12 (`0x402294D4` the FSIM preview), or ID 11
(`0x401FF348` the generic shim with an FSIM path in its logged arg).**
**With count == 12 and no burst satisfying (i)+(ii): the last records fall before the
lever-review phase → the outcome is INCONCLUSIVE (capacity), never outcome 2.** With
count == 12, a valid outcome 1 requires an explicitly identified review burst under this
rule. (The CNTPCT tick frequency is not pinned in the held evidence — stated honestly —
so the rule is in relative-gap form, which the ~10 s vs sub-second gap scale makes
frequency-independent; the two-largest-gaps threshold is the numeric commitment.)

**The next step after a capacity-INCONCLUSIVE** (the owner's direction): reduce
pre-review hits — drop or filter the noisiest sinks (the FILMMODE capture family, IDs
3–10, is the expected noisiest) or shorten the arc — **not a new sink search**.

The driver's own printed classification is advisory; the final outcome classification
is the lead's, applying this rule over the driver's decoded records.

## B. The integrity readback (a separate read-only pass; the session driver stays as
validated)

After Phase C's buffer read and **before the owner's power cycle**, re-read the full
installed blocks with the existing validated `0x1027` read path — the separate script
`scripts/disassembly/t351_integrity_readback.py` (read-only by construction: no write
path exists in it; the `.brn` guard first; fail-closed):

1. the stubs/handler at `0x40E4E900` (432 B, window `0x9FE`) vs the placement image
   (`e0ac7a1c…`) — byte-for-byte, no exemptions;
2. the handler C3 + buffer region at `0x40E4EB00` (416 B, window `0xBFE`) vs the output
   image (`a127305b…`) — **excluding the buffer's written records** (records
   `[0, count)` at `BUF+16`, `BUF = 0x40E4EB70`) and the header's live words
   (`[BUF+4]` count, `[BUF+12]` status), with the record-0 install-counter exception
   (with `count == 0`, the word at `BUF+16` is the install counter, expected
   `0x5A5A0002`); everything else — the 112 B handler C3, the `SLOG` magic and cap
   words, the unwritten records' sentinel — must match byte-for-byte;
3. the install image at `0x40E4EF10` (384 B, window `0x100E`) vs the FIXED install image
   (`6c4a3df3…`) — byte-for-byte, no exemptions.

**Any mismatch → the outcome is INCONCLUSIVE (integrity), whatever the buffer shows.**
The pass runs while the camera is still attached post-arc (the owner power-cycles
after it).
