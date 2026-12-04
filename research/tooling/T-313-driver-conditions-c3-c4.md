# T-313 (XHF-529): driver conditions C-3 and C-4

Analyst report. Date: 2026-12-04. Owner approval: both conditions were approved as
**requirements** on 2026-12-04 (the T-307 sign-off left them as owner decisions).

- **C-3** (sign-off risk (a), scope "Zero-pop and drivers"): re-run the `.brn` guard
  after any mid-session reconnect, before the next arm; fail closed if the guard
  cannot complete.
- **C-4** (scope "Any new hook image"): widen the ABI write-set classifier to every
  A32 class that can write r4–r11/sp/lr before a new image is pinned.

**Verdict: PASS for both conditions** (implementation + stub suite + controls), with
the scoped leftovers in §7. Nothing was run against a device; all USB I/O in this
work is the T-306 fake camera / in-process stubs.

> **Repository state at handoff.** The agent's edit permission denies every path
> this task owns outside `scripts/disassembly/` and `research/disassembly/`
> (`tools/h12/sidc-payload.py`, `tests/t306-*.py`, `research/tooling/`, the SHA pin
> sites, the historical addenda). The implementation and every run below were
> therefore done in `$TMPDIR/opencode/xhf-t313-work/`, an exact `git archive HEAD`
> (`82e7980`) export with the patch applied; `firmware/extracted`,
> `firmware/original` and `research/captures/f100-discriminator-2026-12-03.bin`
> were symlinked read-only. The content is byte-identical to what the patch applies
> to the repo, so the SHA pins below are the post-patch hashes. The repo itself is
> unmodified pending the lead's application of
> `$TMPDIR/opencode/xhf-t313-patch/t313.patch` (or an edit-permission grant and a
> re-run). This is the one part of the acceptance cannot be completed from this
> session.

## 1. C-3: where a mid-session reconnect can occur, and what now re-runs the guard

`Link.reconnect()` is the single session choke point (`Link._op` reconnects
reactively on a stale handle; `run_live`/`run_zeropop_live` and `_pause` reconnect
proactively). It now increments `Link.generation` on every fresh session, and all
adapters (`_ZpLinkIO`, `_GoLinkIO`) expose it.

| Path | Reconnect points | C-3 behaviour |
|---|---|---|
| Legacy CLI `--run` (default/merged/readout/memread) | startup; every `_pause` resumption; any stale-handle op | The T-307 per-arm guard already ran before every arm. T-313 records the generation the guard certified; if a reconnect lands between the guard and the arm (e.g. during the F1 post-guard payload re-verify), the guard + re-verify are re-run, bounded to 3 attempts, then the arm is refused. A reconnect during the arm write restores the slot and stops. |
| CLI zero-pop (`run_zeropop_live` → `go_zeropop_run`) | startup; any stale-handle op inside the round | The pre-round guard's generation is passed in. At the P2 arm (slot restored) a reconnect re-runs `brn_guard` + the PTP sweep; a failed/incomplete re-guard refuses. At the P3 arm the slot holds the merged gadget, so a guard's `0x1008` would fire it: a reconnect there restores and stops instead of arming (the recorded T-307 constraint). A reconnect during the arm read or write refuses/restores before any trigger. |
| t294 / t300 drivers | startup; any stale-handle op between/inside rounds | The driver `_brn_guard` runs at session start and its generation is carried in a `gstate` across rounds; `_round` passes the driver's own guard into `go_zeropop_run`, so the same re-guard/refusal logic applies per round. |
| `brn_guard` itself | a reconnect while the 0x1007/0x1008 sweep is in progress | The sweep is refused: a partial enumeration is not a verified card state (fail-closed). |

The zero-pop code path also got a module constant `_C3_REGUARD` (default `True`)
that exists only so the revert control R14 is a one-anchor, faithful revert.

### C-3 properties (new, counted)

| Property | Scenario | Result |
|---|---|---|
| `Q8.c3.t300.brn_after_midsession_reconnect` | the old RESIDUAL: disconnect + a `FIRMWARE.BRN` object added at seq 432, inside round 1's P1 | PASS — arms after it = 0, rc 1 (was 8 arms, rc 0) |
| `Q8.c3.t300.midsession_guard_failure_refuses` | same reconnect, and GetObjectHandles then answers `0x2019` | PASS — no arm after the reconnect, rc 1, "REFUSING" printed |
| `Q8.c3.t300.armed_slot_reconnect_refuses` | reconnect at seq 199 while the slot holds the merged gadget | PASS — no further arm, slot restored and verified, rc 1 |
| `Q8.c3.t294.brn_after_midsession_reconnect` | the same scenario on t294 (seq 424) | PASS — arms after it = 0, rc 1 |
| `Q8.c3.cli.zeropop.brn_before_next_arm_after_reconnect` | CLI zero-pop, reconnect + `.brn` at seq 165 (before the first arm) | PASS — no arm after it, rc 1 |
| `Q8.c3.cli.zeropop.armed_slot_reconnect_refuses` | CLI zero-pop, reconnect at seq 198 (slot armed) | PASS — no further arm, slot restored and verified, rc 1 |

The old `RESIDUAL.t300.brn_after_midsession_reconnect` is now a counted PASS
property (renamed `Q8.c3.t300...`); it is no longer reported as "residual".

## 2. C-4: the widened ABI classifier

`_abi_writes_bad_reg` in `tools/h12/sidc-payload.py` now dispatches to
`_abi_writes_bad_reg_wide` (`_ABI_WIDENED = True`). The original narrow function is
kept verbatim as `_abi_writes_bad_reg_narrow` for the 0-disagreement comparison and
the R13 revert control.

Classes covered (previously missed unless noted): immediate and register
data-processing for **all** opcodes (not only ORR/ADD; TST/TEQ/CMP/CMN excluded),
MOVW/MOVT, MRS, CLZ, BLX(register), MUL/MLA/MLS and the long-multiply RdHi/RdLo
pair, the halfword multiply family (SMLAxy/SMLAWy/SMLALxy/SMULxy), SWP/SWPB,
LDREX/STREX and the byte/half/doubleword exclusives, every load form
(LDR/LDRB/LDRH/LDRSB/LDRSH/LDRD/LDREX, doubleword Rt,Rt+1), LDM/STM/PUSH/POP
(list + base writeback), B/BL/BLX(immediate) (lr), MRC/MRC2, MRRC/MRRC2, and the
LDC/STC/VFP/NEON multiple and element/structure base writeback. Base writeback is
flagged for pre- and post-indexed forms.

**Data positions are excluded by position, never by the classifier**: each image's
literal pool (`MR_POOL_WORDS`, the new `RO_POOL_WORDS = 7`, `PAYLOAD_POOL_WORDS = 3`),
the LDR-pc tail literal (`_abi_data_positions`: the word after `nop; ldr pc,[pc,#0]`),
and the m2s table island `[76, 92)` (as before). This matters: the widened classifier
would otherwise flag the tail literal `0x4005B90C` as `and r11,...` and the m2s island
word `0x10004054` as a media write. Both are data by construction.

The drivers' preflight now also calls `abi_gate_current()` (the widened in-process
gate) on each image the driver selects, so a driver-armed image is checked by the
T-313 classifier and not only by the standing gate subprocess.

### C-4 properties (new, counted)

- `Q8.c4.classifier_corpus`: 31 directed words, including the sign-off's ten
  (`mov r4,#1`, `add r4,r4,#1`, `sub sp,sp,#8`, `sub r6,r0,r1`, `pop`, `push`,
  `mul`, `ldrh`, `bl`, `and r7,r0,#imm`) plus MOVW/MOVT, all load forms, LDM/STM,
  BLX, CLZ, MRS, MRC, the halfword/long multiplies and base writebacks; 11
  must-not-flag controls. PASS: 0 missed, 0 false positives.
- `Q8.c4.pinned_images_capstone_agreement`: for all 8 pinned MR images plus the A6
  payload and read-out image, 850 code words scanned after the documented data
  exclusions; **0** widened-vs-standing-gate disagreements and **0** capstone
  bad-register writes. `capstone 5.0.7`, `CS_ARCH_ARM`/`CS_MODE_ARM`. The standing
  gate's own `writes_bad_reg` is extracted from `tests/t300-abi-gates.py` via `ast`
  and compared word-for-word (not a re-implementation).

The pinned images are clean today for the same reason the T-307 sign-off found: the
only widened hits in the raw (pre-exclusion) spans are the tail literals and the m2s
island (7 raw hits, all data).

### Independent decoder differential

`scripts/disassembly/t313_abi_differential.py` (new, deterministic for `--seed`):
directed corpus + a seeded random corpus, compared with capstone 5.0.7. The
under-approximation direction is the safety one and is the FAIL condition.

```
capstone 5.0.7; classifier _ABI_WIDENED=True
directed corpus: 31 words; classifier missed []; capstone did not confirm []
random corpus: 200000 words (seed 0xc4); 173414 decoded by capstone
  under-approximation (capstone write missed by the classifier): 0
  over-approximation (classifier flags, capstone does not; fail-closed, reported): 13135
PASS: every directed class is flagged and no decoded word is missed
```

The 13,135 over-approximations are expected: BL/BLX (lr), base writebacks and media
read operands are flagged conservatively. Two oracle canonicalisations were needed:
capstone does not mark MRC/MRC2's destination as a write, and it leniently decodes
some non-canonical MRS words that are architecturally TST (filtered by
bits 19-16 = 0xF and bits 11-0 = 0).

## 3. Files changed, with SHA-256 (pre-edit → post-edit)

The pre-edit state is HEAD `82e7980` (clean). The brief and `tests/t306-mutation-controls.py`
PINS still said t300 = `db34d003…`; the lead's dated F107 comment (item D, `82e7980`)
had already changed the file to `b81d12db…`, which is the pre-edit hash used here.
The mutation controls' pin assert was failing on that drift before this task.

| File | Pre-edit | Post-edit |
|---|---|---|
| `tools/h12/sidc-payload.py` | `20b2ad5af1056bf3cf8123e94f3cf33a15b019e25cf6b1e1813b956fe62b9032` | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| `scripts/disassembly/t294_dual_read_session.py` | `822c2a0f2412c4537500f781a0cc72920cd71f9750d2c2218852306543b21700` | `145fabd112fc891bca063fd4b8490415cf2f2af4e374c9593c826015cd670055` |
| `scripts/disassembly/t300_strap_read_session.py` | `b81d12db150eac53ed3599300dae265e3f2cc6500a375267614ec5722ff0851e` | `9eb693be3a6d8039f3d364953f86373ded30cb58baf940ed78b8d0fa458e7cbc` |
| `tests/t306-driver-safety.py` | `e77b730991403b617ab7db9e0a8135e399cd723c22c239acde26f8406afd19a6` | `f32ec7aa7eb595bcd9416750df66d57c9946c36cb0a606105f8cc97a134114ed` |
| `tests/t306-mutation-controls.py` | `bec0adac2a773ffbf7502214412553bbf4c30cdb2bdddeeea9966e562246484b` | `ce98017c5563ee43febd3f0d2301964f3064098e47852a154940ab3fd665cec4` |
| `scripts/disassembly/t313_abi_differential.py` | (new) | `f9466cd97e3939eec45cd5075a12d8d3ed7efee1a2c1f7df715d68c381c8d83f` |
| `research/tooling/T-313-driver-conditions-c3-c4.md` | (new, this report) | self-referential; omitted (it is the file you are reading) |

The t300 driver's dated F107 correction comment above the `_decode` DEFAULT-name print
(the lead's item D, `82e7980`) is intact; t294 is unchanged except for C-3/C-4.

## 4. Suite results

**Before** (unmodified repo HEAD `82e7980`):

```
python3 -I tests/t306-driver-safety.py --json $TMPDIR/opencode/xhf-t313-baseline/before.json
T306 SUMMARY: 137/137 properties PASS; 27084 recorded runs
RC=0
```

**After** (patched tree):

```
python3 -I tests/t306-driver-safety.py --json .../final_a.json
T306 SUMMARY: 145/145 properties PASS; 27090 recorded runs
RC=0
```

The 8 new properties are the 6 C-3 and 2 C-4 properties in §1/§2; the 6 extra
recorded runs are the six C-3 scenarios. Both runs are byte-identical (`cmp` on the two JSON files) — §8.

## 5. Mutation controls

```
python3 -I tests/t306-mutation-controls.py
T306 CONTROLS: 20/20 bite; originals unchanged (SHA-256 re-verified); scratch … removed=True
RC=0
```

C1–C5, R1–R5, R6a, R6b and R7–R12 still bite after the `install()`/`_arm_guard_ok`
refactor (R5's anchors and R9's indentation were updated for the new text; R5 now
disables the guard call through `_arm_guard_ok` itself so the generation bookkeeping
stays consistent). The two new controls:

```
BITES  R13 REVERT C-4 (the narrow T-300 classifier): Q8.c4.classifier_corpus:
       original PASS -> mutant FAIL  [widened=False; 31 must-flag, missed
       ['mov r4,#1', 'add r4,r4,#1', 'sub sp,sp,#8', 'sub r6,r0,r1', 'pop {r4,pc}',
        'push {r4,lr}', 'mul r4,r0,r1', 'ldrh r4,[r0]', 'bl', 'and r7,r0,#255', …]]
BITES  R14 REVERT C-3 (no zero-pop re-guard after a reconnect):
       Q8.c3.t300.brn_after_midsession_reconnect: original PASS -> mutant FAIL
       [disconnect+card change at seq 432; reconnects=1; arms after it=8; rc=0]
```

R13 restores the exact narrow classifier (`_ABI_WIDENED = False`) and the corpus
property lists all ten sign-off encodings as missed. R14 disables the zero-pop
re-guard (`_C3_REGUARD = False`) and the reconnect scenario returns to the old
8 arms, rc 0.

## 6. SHA re-pin table

Living pins updated in place (value only; bodies untouched):

| Site | Old | New |
|---|---|---|
| `tests/t306-mutation-controls.py` `PINS["tool"]` | `20b2ad5a…` | `5cc2c9b5…` |
| `tests/t306-mutation-controls.py` `PINS["t294"]` | `822c2a0f…` | `145fabd1…` |
| `tests/t306-mutation-controls.py` `PINS["t300"]` | `db34d003…` (already stale) | `9eb693be…` |
| `tests/t281-zeropop-validation.py` `TOOL_SHA_T288R` | `20b2ad5a…` | `5cc2c9b5…` |
| `tests/t286-jpg-open-count-validation.py` `TOOL_SHA` | `20b2ad5a…` | `5cc2c9b5…` |
| `tests/t276-usb-getobject-stub.py` `T288R_SHA` | `20b2ad5a…` | `5cc2c9b5…` |
| `tests/t294-m4i-build-validation.py` docstring + `TOOL_SHA` (2) | `20b2ad5a…` | `5cc2c9b5…` |
| `tests/t294-m4i-build-validation.py` `DRIVER_SHA` | `822c2a0f…` | `145fabd1…` |
| `tests/t300-m2s-build-validation.py` `TOOL_SHA_EXPECTED` | `20b2ad5a…` | `5cc2c9b5…` |
| `tests/t300-m2s-build-validation.py` `DRIVER_SHA_EXPECTED` | `db34d003…` (stale) | `9eb693be…` |
| `tests/t278-usb-getobject-validation.py` tool SHA arg | `20b2ad5a…` | `5cc2c9b5…` |
| `tests/t311-address-gate.py` t300 SHA arg | `db34d003…` (stale) | `9eb693be…` |
| `tests/t311-existing-gate-probe.py` t300 SHA arg | `db34d003…` (stale) | `9eb693be…` |
| `scripts/disassembly/t289_cprime_image.py` `TOOL_SHA256` | `20b2ad5a…` | `5cc2c9b5…` |
| `scripts/disassembly/t280_zeropop_trigger.py` tool SHA | `20b2ad5a…` | `5cc2c9b5…` |
| `scripts/disassembly/t283_jpg_open_count.py` `TOOL_SHA_T288R` | `20b2ad5a…` | `5cc2c9b5…` |
| `scripts/disassembly/t289_cprime_evidence.py` `TOOL` | `20b2ad5a…` | `5cc2c9b5…` |

Historical records — dated addenda appended, bodies not rewritten (the `afa4e82`
discipline):

- `research/validation/T-307-driver-fixes.md` — addendum: its tool/t294/t300 hashes
  are the T-307 snapshot; T-313 supersedes them; the controls pin drift it recorded
  is fixed.
- `research/validation/T-307-signoff.md` — addendum: C-3 and C-4 are now
  implemented and verified; its `db34d003` t300 hash predates the lead's item-D
  comment; the current hashes are in this report.
- `research/validation/T-311.md` — addendum: the t300 hash it verifies is the
  pre-T-313 file; the t311-address-gate capture mismatch is pre-existing (§7).

No pin site remains outside this table in `.py` files (checked by full-hash grep,
excluding `research/audits/`).

## 7. Honest leftovers

1. **The standing gate `tests/t300-abi-gates.py` still contains the narrow
   `writes_bad_reg`.** It is outside this task's write grant, so it was not edited.
   All arming paths are covered by the widened in-process gate
   (`preflight_images` / `abi_gate_current`, including the drivers' preflight), but a
   new image added to that test's `IMAGES` list would still be scanned narrowly
   there. **Before a new image is registered in the standing gate, widen its
   function to the body of `_abi_writes_bad_reg_wide` and add the same
   `_abi_data_positions` exclusion** (the tail literal would otherwise be flagged).
   Until then, C-4's "before a new image is pinned" guarantee is enforced at the
   tool's arming gates, not at the redundant test.
2. **Media/multiply over-approximation.** The classifier flags some read operands of
   exotic media encodings and every BL/BLX (lr). This is fail-closed and does not
   affect the pinned images, but a hypothetical new clean image using such an
   encoding could be refused. The 0-under-approximation differential is the safety
   evidence; minimality was not a requirement.
3. **The armed-slot reconnect window cannot be re-guarded.** While 0x124A holds the
   merged gadget, a guard's 0x1008 on a JPG would fire it; the round therefore
   restores and stops. The properties assert the refusal, not a re-guard. No mode
   silently skips C-3.
4. **Older live scripts call `go_zeropop_run` without guard arguments** and carry no
   `.brn` guard at all: `t272_l1s_sequence.py`, `t280_zeropop_trigger.py`,
   `t287_live_session.py`, `t288_discriminator_session.py`,
   `t289_cprime_round1.py`, `t289c_rounds.py` (verified by grep). They are
   historical/superseded, and the brief scoped C-3 to t294/t300 + CLI zero-pop;
   if any is reused live it needs the same treatment plus the standing `.brn`
   guard. This is a pre-existing gap, not introduced here.
5. **`tests/t294-m4i-build-validation.py` could not run in the archive tree** because
   its C3.8 check shells `git show 6780914` (no `.git` in a `git archive`). Its two
   pins were updated; run it in the repo after applying the patch.
6. **`tests/t311-address-gate.py` fails identically on the unmodified repo**:
   `INPUT ERROR strapcap: size 1899 sha 711f… (want 1094 5053…)`. Pre-existing
   capture mismatch, not caused by T-313. `tests/t311-existing-gate-probe.py`
   passes (43 checks), as do t276 94, t278 382, t281 145, t286 181, t300-abi-gates
   13, t294-m4i audit 55 / emulation 33, t300-m2s audit 56 / emulation 66 /
   build-validation 26.
7. **Repo write blocked by the agent permission rules** (see the handoff note at the
   top). The patch is the deliverable until the lead applies it or grants the edit
   scope.

## 8. Reproducible artifacts and commands

- Patch: `$TMPDIR/opencode/xhf-t313-patch/t313.patch` (unified diff, `a/`/`b/`
  paths), with full copies under `.../files/`.
- Report (this file): `$TMPDIR/opencode/xhf-t313-work/research/tooling/T-313-driver-conditions-c3-c4.md`.
- Differential script (also added in the repo under `scripts/disassembly/`):
  `python3 -I scripts/disassembly/t313_abi_differential.py --words 200000`.
- Baseline:
  `python3 -I tests/t306-driver-safety.py --json $TMPDIR/opencode/xhf-t313-baseline/before.json`
- Final suite (twice; byte-identical JSON):
  `python3 -I tests/t306-driver-safety.py --json .../final_a.json`
  and `.../final_b.json`; `cmp` reports identical.
- Controls (twice; BITES lines byte-identical after normalising the scratch path):
  `python3 -I tests/t306-mutation-controls.py`
- One-off controls: `--only R13,R14` and `--only R5`.
- Preflight/pin tests: the commands in §7.6, plus `t311-existing-gate-probe.py`.

All runs used `python3 -I` (3.14.6) with the USB poison planted by the suite; no
device, no network, no live round. Mutants and scratch copies lived only under
`$TMPDIR/opencode/xhf-t313-*`; the originals' SHA-256 were checked before and after
each control run (`originals unchanged` in every summary).

---

**T-314 addendum (2026-12-04, disassembly analyst, XHF-530).** The T-300 driver
`scripts/disassembly/t300_strap_read_session.py` recorded above at `9eb693be…`
was re-pinned to `976495ba…` by the T-314 `_decode` correction (byte-only key/
name decisions, real-NUL split, real-newline join). The living pin sites are now
on `976495ba…`; the full old→new table and verification are in
`research/tooling/T-314-t300-validation-decode-fixes.md`. This report's body is
unchanged.
