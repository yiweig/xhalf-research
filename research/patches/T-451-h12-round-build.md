# T-451 — the H12 resolver round's driver instantiation (deliverables + gates)

> **Status: TIER-1 BUILD — NOTHING DEPLOYED. `SESSION_APPROVED=False` in the
> committed source; the driver refuses `--run` without the exact go string;
> no live work, no USB traffic, no Linear writes.** This is the runnable,
> fail-closed instantiation of the T-450 target set on the **unchanged
> validated payload** (`t367_read_code.bin` `f0f7174b…`, 344 B, `lr`-clean per
> T-446 V1). It is ready for the validator + the plan-critic before the
> owner's go request; nothing here authorises a sitting.

**Task:** T-451 (Linear XHF-697, team XHF), patch-engineer, 2026-12-16.
**Inputs (hash-verified in gates):** T-450 target spec (`8a140ee6…`), the
validated T-380-lineage driver `632bff5b…` @ `c27ab7d` (working tree
byte-identical), the unchanged payload `f0f7174b…` (344 B) + manifest
`b83c8c66…`, tool `5cc2c9b5…`, `owner_pub.pem` `14a06c83…`.

**Deliverables (all committed):**

| Artifact | Path | SHA-256 |
|---|---|---|
| Driver delta | `scripts/patches/t451_session_driver.py` | `c93474a7…` |
| Wrapper | `scripts/patches/t451_live_wrapper.py` | `7917291b…` |
| Gates suite | `scripts/patches/t451_gates.py` | `263eb511…` |
| Manifest | `scripts/patches/t451_manifest.json` | (this task's pin manifest) |
| Payload (UNCHANGED, git-ignored bytes) | `build/payloads/t367_read_code.bin` | `f0f7174b…` |

**Gates (all green, exit non-zero on any failure):** driver `--self-test`
**40/40**, `--simulate` **14/14**, gates suite **60/60** (sentinel
re-affirmation incl. 2 frozen controls, the 12-case refusal set, the §3
grading rows, the wrapper pin consistency). Reproduce:
`.venv/bin/python3 scripts/patches/t451_session_driver.py --self-test`
and `.venv/bin/python3 scripts/patches/t451_gates.py`.

---

## 1. The round structure as built

One invocation = one sitting (the T-380 `--sitting` pattern: log header +
output filename only for the shared rounds). Five logical rounds, execution
order R1 → R2 → gate-0/R3 → R4 → R5; every dependent entry is built from its
source capture **after** that capture and **before** any camera traffic for
that round:

| Round | Kind | Entries / dependent build | Total | Image |
|---|---|---|---:|---:|
| **R1** | static | `(0x413B5B94,4)`, `(0x40D7BCF4,4)`, `(0x40D65424,4)` | 12 B | 416 B |
| **R2** | static | `(0x40E0F514,0x10)` | 16 B | 384 B |
| **R3** | dependent, **gate-0 gated** | `P = word_at(R1,0)` (`*0x413B5B94`); block `(P, 0x2C)` | 44 B | 384 B |
| **R4** | dependent | `P = word_at(R2,8)` (`*[0x40E0F51C]`); block `(P, 0x60)` | 96 B | 384 B |
| **R5** | dependent | `P = word_at(R1,8)` (`*[0x40D65424]`); block `(P, 0xA0)` | 160 B | 384 B |

- **Sittings.** `baseline` (first, tethered): R1/R2 + R3-gated (expected
  skip — the live USB value of `0x413B5B94` is NULL) + R4/R5; closes with the
  owner-step instruction printed. `post` (after the owner's **unplugged**
  lever press + replug): R1/R2 fresh, gate 0 on its own R1 slot, R3/R4/R5,
  then the §3 grading against the baseline snapshot (`--baseline`,
  default `build/t451-baseline.bin`; **missing baseline refuses before any
  traffic, rc 2**). Both sittings share the identical round set and camera
  traffic per round; only the log tag, output file and the grading differ.
- **Gate 0.** On the view-slot refusal (NULL/misaligned/section-absent/
  crossing/past-2³² — the single refusal class), the node round is
  **SKIPPED**, `INCONCLUSIVE` is recorded in provenance (`gate0`), the
  remaining rounds **proceed**. A PB/P24 refusal is **fatal- INCONCLUSIVE**
  (rc 3, restore+verify, close, nothing sent for that round) — T-450 §4
  P-3/T5 refused rows.
- **Grading (driver-printed, T-450 §3).** The `post` sitting prints the
  baseline-vs-post deltas of `+0x9D/+0x9B/+0x9A`, the PB parse fields
  (`[+0x6]/[+0x5E]/[+0x48]`, P-1/P-2 evidence), the slot/layer raw words
  (G-3 cross-check vs the statics `0x413DA2D4`/`0x40E65D88`), the callback
  row (C-1…C-6), then the verdict: **L2** (L-1 fresh → strong; L-1 stale /
  L-2 → L2-compatible **PROVISIONAL**, the staleness falsifier carried
  verbatim), **SNAP2** (S-1), **INCONCLUSIVE** (X-1 conflict, S-2, N-0,
  D-0, G-0/G-1 as applicable). Layer rows O-1…O-3 are printed as
  corroboration only (non-discriminating, T-450 §3.5).
- **Snapshots.** `build/t451-<sitting>.bin` (concatenated round captures)
  + `build/t451-<sitting>-provenance.json` (round names, entries, SHAs,
  gate-0 state) — git-ignored by `build/`.

### 1.1 Interpretation note (baseline dependents)

The brief lists the baseline as "statics"; T-450 §5's layout ("the same
target set read twice") is what makes the **baseline-vs-post deltas** of
`+0x9D/+0x9B/+0x9A` computable at all — without baseline R4/R5 captures there
is no "before" side of the delta. The baseline sitting therefore runs the
same gated round set (R1/R2 + R3-gated + R4/R5). In tethered USB state the
PB/P24 pointers are their static initialisers and the blocks read cleanly;
this is the §5 baseline the grading is designed against.

---

## 2. The driver delta vs the validated lineage (reported per the stop condition)

The driver was adapted line-for-line from `t367_read_driver.py`
(`632bff5b…` @ `c27ab7d`); the **structural** deltas are exactly:

| # | Delta | Rationale / authority |
|---|---|---|
| **D-1** | **Arm-failure restore fix:** the gadget-arm and payload-arm failure returns now call `restore_and_verify()` before `_fail()` (the lineage returned without restoring; the hook could be left armed). | T-446 §2 documented gap; T-450 §4 requires reusing plans to "carry or fix" it. Strictly more fail-closed (idempotent restore). **Flagged for validator re-check — the one change that alters validated behaviour.** |
| **D-2** | Round set R1–R5 + gate-0 skip/continue + `word_at`/`dependent_block(P,length)` (generalizes `dependent_entry(P+0x60,16)`; refusal semantics byte-identical). | The T-450 §5 spec + §4 refusal set (T-446's 12 dependent-refusal cases reproduced against the generalized form). |
| **D-3** | Sittings `control\|lever` → `baseline\|post`; `post` requires the baseline snapshot (pre-traffic rc-2 refusal if absent). | The brief's segmentation; T-380 `--sitting` pattern carried. |
| **D-4** | `grade()` implements T-450 §3 (L-1/S-1/X-1/N-0/G-1 + C/O corroboration + PROVISIONAL qualifiers); the lineage printed raw values for offline interpretation. | The brief: "the readout graded by the driver itself." |
| — | **Unchanged:** the single `TableConstructionRefused` class, `TOOL_SHA`, `.brn` guard, `WRITE_SPANS`/`wr()` span checks, payload SHA pin vs manifest, `table_va`, counter seed + status/count clear, the acceptance triple per round, restore+verify each round, 16-B images, ≤432 B span, `SESSION_APPROVED=False`, fail-closed go/sitting checks. | Verified by `git diff`-class inspection + the gates suite's refusal set. |

---

## 3. The payload (unchanged) and the sentinel re-affirmation

`build/payloads/t367_read_code.bin` is **byte-identical** to the validated
image (`f0f7174b…`, 344 B); nothing in this task touched it. The gates suite
re-affirms T-446's V1 on those bytes:

- **Decode:** 77 A32 words in reachable `[0,+0x134)`; tail `ldr pc` @`+0x130`
  with pool `0x4005B8C4` @`+0x154`; **zero `lr` operands in reachable code**
  (the sentinel holds at the `0x4005B8C4` tail on every exit path by
  construction — the payload never writes `lr`); **zero MCR** (the
  ICIALLUIS class census is trivially green).
- **Mutant:** the copy-loop `ldrb r2,[r1],#1` (`0xE4D12001`) → `ldrb
  lr,[r1],#1` trips the census (the X124-shaped clobber would be caught).
- **Frozen controls bite:** `t440_alias.bin` (`e3089259…`, the retired
  `lr`-clobbered image) shows 3 `lr` writes under the same census;
  `t433_swap_p1.bin` (`60abdfb6…`) trips the MCR census (8 sites).

---

## 4. The refusal set (T-450 §4 as implemented)

All refuse **before any camera traffic** via the single
`TableConstructionRefused` (never `KeyError`, never a wild deref), 14 cases
gated: `desc_for` NULL/unmapped; `make_table` NULL/>3/>352/mismatch;
`dependent_block` NULL/non-int/misaligned/absent-section/past-2³²/crossing
(per length class node/PB/P24); `word_at` short capture; `make_image`
overlap. Per-round, the payload's own `0xE0` refusal is enforced by the
acceptance triple (counter-advanced + status==1 + count==total): status
`0xE0` or any mismatch → INCONCLUSIVE (rc 3), restore+verify, close,
nothing further sent. The observed live NULL view slot is the **gate-0**
path (§1) — a skip, not a session death — exactly as specified.

---

## 5. Wrapper, pins, manifest

` t451_live_wrapper.py` mirrors the T-443 canonical wrapper: the complete
pre-flight pin set (payload `f0f7174b…`, manifest `b83c8c66…`, driver
`c93474a7…`, tool `5cc2c9b5…`, `owner_pub.pem` `14a06c83…` — carried for the
joint pin discipline; the read round never uses the key and there is no
candidate verify to substitute), fail-closed exit before the link opens,
then `real_run(mod, io, link, sitting, baseline_path)`. Its own SHA is
pinned by the manifest above (the T-443 convention). Invocation:
`python3 scripts/patches/t451_live_wrapper.py <log> <baseline|post> [baseline-path]`.
The gates suite executes the pin-consistency check offline (every pinned
value == live file hash; wrapper pin values == manifest).

---

## 6. Failure modes (this build, had it run)

What it changes: nothing persistent — RAM-only reads; every round restores
and verifies the hook (`ZP_HOOK_OFF` slot), and the session ends with
`SESSION_APPROVED=False` and the link closed. What it preserves: all flash
bytes, the first stage, the NAND header (untouched — no image is built).

| # | Failure | Consequence | Recovery |
|---|---|---|---|
| (a) | **Gate-0 NULL in `post`** (expected per T-450 §2 — the record leans against the view slot surviving the USB attach) | Node round skipped; verdict rests on P24/PB rows; if those are also silent → INCONCLUSIVE. No camera harm (read class). | Re-scope the sequence/trigger offline (re-plug timing, owner-hold of the review state); a fresh go if retried. |
| (b) | **Stale markers** (baseline not fresh) | Verdict degrades to PROVISIONAL on the page (printed, not hidden); the §3 table's own falsifier. | None in-round; the two-photo discipline of any future fix design must account for it. |
| (c) | **Any refusal / payload `0xE0` / acceptance failure** | INCONCLUSIVE (rc 3), hook restored, nothing further sent. | Report the refusal verbatim; no patch-and-rerun under the same go. |
| (d) | **Arm-failure edge** (the D-1 fix) | Restore+verify before return; hook not left armed. | — (fixed; validator to confirm). |
| (e) | **Wedge** (read class has never wedged in dozens of rounds — T-446 V3) | Standing wedge protocol: record round+phase, stop, no re-run that night. | Battery pull (standing); RAM-only, nothing flashed. |

A mistake here **cannot stop the APP before USB/PTP** — the payload runs
only inside armed hook pops long after boot, exits via the validated
`0x4005B8C4` tail, and writes nothing to flash. **Disable-without-reflashing:
not applicable** (nothing is flashed).

---

## 7. Open items for the validator + the critic

1. **D-1 re-check** (the one behaviour change vs the validated lineage):
   confirm the arm-failure restore addition is exactly as safe as claimed
   (idempotent restore; no double-restore path exists in this driver shape).
2. **Baseline coupling:** `post` refuses pre-traffic without the baseline
   snapshot files. The session plan must choreograph baseline → owner step →
   post as separate invocations (the wrapper is invoked per sitting) — the
   owner's verbatim lever-press steps (unplugged, battery) belong in the
   session plan + button card, not the driver.
3. **Grading conservatism:** L-1/S-1 verdicts are **PROVISIONAL** whenever
   the baseline side is not fresh or PB evidence is absent — the driver
   prints the qualifier; the plan must not read it as CONFIRMED (T-450
   §3.5). No live discriminator is claimed beyond one sitting's deltas.
4. **Persistence (§2 of T-450) stays UNKNOWN**: gate 0 is the bound, not a
   guarantee. The plan should state the gate-0-NULL path as an expected
   outcome with its own readout, not a session failure.

**Single best next step:** the independent validator runs the gates suite +
the D-1 re-check, then the plan-critic reviews the session-plan draft
(baseline → owner step → post choreography, the go pins above, the wedge
protocol, the day-of attestation) — **before** the owner's Tier-2 go
request. No live work until that go; the camera stays off and stock.

**Post-validation fix (T-452 V3):** `grade()` now implements the O-rows
(O-1/O-2/O-3 per T-450 §3.3 — layer `0x13` + L-1 markers → **INCONCLUSIVE**
conflict; O-1/O-3 corroboration only) and the S-1 fresh qualifier
(**PROVISIONAL on message identity** always). New pins after the fix:
driver `bbb423c1…`, gates `1faf833a…`, wrapper `1cd01264…`; suites re-run
green (self-test 40/40, simulate 18/18, gates 63/63); the validator's
`t451-round.py` O-2 probe is green (the 2 red rows are that file's own
hardcoded pre-fix SHAs, for the validator to re-pin).

---

*Tier-1 build only. The lead owns canonical grades and the Linear record.*
