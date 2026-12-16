# T-443 Tier-1 Build Report — Option 1, rebuilt `lr`-clean (the lr-fix route decision)

**Task:** T-443 (Linear XHF-688). **Role:** `patch-engineer` (Tier 1:
build only, NEVER deployed; nothing sent to any camera; bytes out of
git in `build/payloads/` only). **Date:** 2026-12-16. **Spec:** the
owner's route decision (XHF-652, 2026-12-16), the package Rev 2
(`research/plans/2026-12-16-lr-fix-route-decision.md`, commit
`d55ef2d`, critic E1–E6 applied), the lr record (Failure X124
 XHF-685; `research/disassembly/T-441-lr-clobber-verification.md`;
`research/validation/T-442.md` with `tests/t442-lr-gate.py` +
`tests/t442-driver-attacks.py`), the sitting-1 statutes
(`research/plans/2026-12-16-dryrun-sitting1.md`), and the T-437
pipeline build.

> **What this report is.** The Option-1 slice + verify payloads
> rebuilt `lr`-clean (with `dsb sy`/`isb sy`), the hardened driver
> (Rev-2 fix list), the wrapper (complete pin set + the mandatory
> `owner_pub.pem` SHA-256 pin), and the gates that prove them
> (including the **lr-sentinel gate on every exit path** and the
> frozen-ICIALLUIS control). **Nothing here is represented as
> live-proven.** The chain that follows this build (independent
> validation → plan-critic → a fresh Tier-3 go on exact pins) owns
> the go decision. The HOLD stands on all live work.

## 0. The owner's premise, verbatim

The owner decided (XHF-652, 2026-12-16): **OPTION 1 — REBUILD THE
T-437 LIVE-ENTRY SLICE + VERIFY ROUTE, `lr`-CLEAN. Option 2 HELD as
the fallback if the slice leg wedges.** Carried verbatim as this
build's premise:

- **His reasoning:** the alias route only existed to work around
  T-438's confounded correlate; Option 1 avoids a new non-identity
  alias risk class, keeps the in-payload `len>0` and straddle
  checks, runs fewer rounds, and gives both the sitting-1 swap and
  the cleanest discriminating readout — **Option 2 HELD as the
  fallback if the slice leg wedges.**
- **The three binding rebuild requirements:**
  1. **The `lr` invariant:** internal `lr` use is PERMITTED — with
     an explicit save/restore (his hint: a save slot such as
     `[ip, #0x2C]`, to keep the `maint` helper shared and the
     payload under 472 B) — provided **every exit path —
     fast-path, acting, and every refusal — arrives at
     `0x4005B8C4` with `lr == 0x4005C6F0` intact.** The mandatory
     `0x4005C6F0` sentinel gate + an `lr`-clobber mutant in every
     emulator, gate suite and validator, alongside the
     frozen-ICIALLUIS control (T-442's `tests/t442-lr-gate.py` is
     reusable — adapted).
  2. **All the Rev-2 co-defect fixes (`d55ef2d`):** the
     architectural `dsb sy`/`isb sy` (`0xF57FF04F`/`0xF57FF06F`);
     the mandatory `owner_pub.pem` SHA-256 pin in the wrapper
     pre-flight + the `_spki_ok` pre-swap check in the driver —
     **stating the joint coverage explicitly (critic residual 1:
     the driver-hash-pin property rests on the wrapper pin + the
     driver's `_spki_ok` jointly)**; the complete imported-file
     pin set in the wrapper; the immediate break on `READ_RESTORE`
     in `leg_reverify`/`leg_reread`/`leg_doubleread` (the `leg_r0`
     pattern); the `run_round` `t1` moved after `warm_pop()` +
     `rd(OUT_OFF + 0x20)` (the real end wall) with no double
     `restore_and_verify` on the failure paths;
     `TableConstructionRefused` clean in the driver (the single
     class — no fork; the guarded-block discipline) with a refusal
     test.
  3. **The fresh go string:** `OWNER-GO-T443-DRYRUN`, carrying the
     standing statutes (the `.brn` guard, the day-of attestation,
     the wedge protocol, the leg-qualified readouts, the 3600 s
     kill, a new log, sitting-1 scope, NO INSTALL under any
     outcome).

## 1. The change, stated exactly

| Artifact | File (committed) | Output (git-ignored) | Size | SHA-256 |
|---|---|---|---|---|
| Slice (self-contained) | `scripts/patches/t443_slice.s` | `build/payloads/t443_slice.bin` | **468 B** (4 B spare of the 472 B ceiling) | `03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629` |
| Verify (read-only) | `scripts/patches/t443_verify.s` | `build/payloads/t443_verify.bin` | **324 B** (148 B spare) | `7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada` |
| Builder | `scripts/patches/t443_swap_build.py` | `build/payloads/t443-manifest.json` | — | `f67007bdcb9a1aeb2acced5daf3aeb119cb62e1c281bcb59370d76edc7a3d571` (source) |
| Gates | `scripts/patches/t443_gates.py` | — | — | `289eb62fb358973b6c12cf3d8ec7b0a3588ef70b50591d041dc8e98a08a4caff` (source) |
| Emulator | `scripts/patches/t443_emulator.py` | — | — | `2469626d7712429a577d17e32d6e6f1330772e9ed111d6784ee10d62334200bb` (source) |
| Driver | `scripts/patches/t443_session_driver.py` | — | — | `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` |
| Wrapper | `scripts/patches/t443_live_wrapper.py` | — | — | `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` |
| Fake harness | `scripts/patches/t443_fake.py` | — | — | `240405a1169540df44798c03510a6dddb49a582143b0fe4e59ff8eb3bf79f0d9` (source) |

**The slice payload (per invocation, one bounded slice):** entry
`str lr,[ip,#0x2C]` → counter guard → CPSR save/mask → pre-write
gates (magic, total 451, **slice length>0**, offset+length≤451,
low-12 ∈ {0, 0x33E}, **slice straddle within the 1 MiB section**,
`L1[slot]==REQ+8` full word; any fail → **E1, no L1 write**) →
record `L1[slot]` at OUT+0x34 → STR remap `(idx<<20)|0x15406` →
**DCCMVAU → dsb sy → TLBIMVA(section MVA) → dsb sy → isb sy** (shared
`maint` block; MCR for DCCMVAU/TLBIMVA/DCCIMVAC only) → write its
slice → PoC-clean (`DCCIMVAC` loop) → **dsb sy → isb sy** → STR
restore the stock word `REQ+8` → the same quintet with isb sy →
verify `L1[slot] == REQ+8` (fail → **F1**, after the restore STR)
→ status 1 → CPSR restore → **`ldr lr,[ip,#0x2C]`** → tail
`0x4005B8C4`. **No invocation ends remapped:** status 1 is stored
only after the restore + its ISB + the verify.

**The verify payload:** same `lr` save/restore discipline; guard →
CPSR → E1 pre-checks (magic, 451, low-12, `L1[slot] == stock`) →
record check `OUT+0x34 == REQ+8` (fail → **F0**, no write) → full
451 B memcmp PLACE-then-OUT-spare (the two `ldrb lr` loops are
covered by the save/restore; fail → **F0**, no write) → status 1.
Zero MCR, zero L1 stores, zero span stores. Its refusal codes and
record contract are **byte-for-byte the T-437 verify's**, so the
driver legs are unchanged in shape.

**Barrier ordering (as required):** C′ (T-289 §4.3, T-290 T290-1)
runs, per direction, `STR → DCCMVAU → DSB → TLBIMVA → DSB → ISB` —
store to walk visibility via DSB+ISB. The T-438 decode
independently established the CP15 vs hint forms as the same
architectural operations; the rebuild uses the **architectural
hint forms** verbatim per the owner's sentence: `dsb sy`
(`0xF57FF04F`) / `isb sy` (`0xF57FF06F`), matching C′ bit-for-bit.
`DCCMVAU(c7,c11,1)` / `TLBIMVA(c8,c7,1)` / `DCCIMVAC(c7,c14,1)`
stay MCR (they are cache/TLB operations, not barriers — no SBZ
form involved, `Rt` is the register operand). **This is hygiene,
not a claimed wedge cause** (run-5 P1 completed with the SBZ
encodings; T-442 §3.3).

**Budget accounting (Requirement 3 of the owner).** Slice **468 B
with 4 B spare** of the 472 B ceiling, verify **324 B**. Delta vs
T-437 (468 B slice): `str lr,[ip,#0x2C]` +1 word, `ldr lr,[ip,#0x2C]`
+1 word, `bl maint` replacing two `adr+b` pairs −2 words → net 0.
Every T-437 in-payload gate (including `len>0` and the straddle
check — the reason Option 1 was chosen) is kept. Pool unchanged
(7 words; the `bl` needs no literals). No deviation from the
owner's requirement set is taken; nothing was dropped.

**Maint-helper call convention.** The owner's hint is adopted as a
call convention: `bl maint` (with `lr` internally overwritten)
and `bx lr` (return). The `bl` word is an R_ARM_CALL relocation
resolved in the builder: the builder's raw `.text` extraction was
extended to **apply the call relocations** (this environment's
clang emits the placeholder with imm24 = −2 until linked; the
builder finalizes both call sites — see §6 for the trap and the
verification).

## 2. Failure modes (mandatory table)

What the patches must preserve: callee-saved r4–r11 + sp (proved);
the hook args r0/r1 (saved/restored); **entry `lr` (saved/restored
on every exit path — the sentinel gate asserts it)**; CPSR
(saved/restored on every masked exit); the descriptor invariant
(every round ends `L1[slot] == stock`, gated after every
invocation in emulation); the record word (written by slice
rounds, checked by verify rounds); the 451 B spans' neighbours
(span stores == slice length, gated by the store trace); the
writer-safe spans and the COLDDATA exclusion (driver transport
unchanged, exact-length + readback).

| Failure | Behaviour in the rebuild | Recovery |
|---|---|---|
| Pre-write gate fail (magic/len104/off+len/slice-len>0/straddle/L1) | **E1, no L1 write, no span write** | None needed; abort, re-scan |
| Restore-verify mismatch (restore store did not land) | **F1, after the restore STR was attempted** (restore-first by trace order, gated) | Power cycle (RAM descriptor rebuilt from flash) |
| Slice write dropped / torn (remap word wrong, store fault analogue) | Slice round still restores + reports 1 (honest limit carried from T-437/ Rev 2 — content proof is the verify round's job); **verify round refuses F0**; driver aborts, swap never reported OK | Power cycle; RAM span is discarded |
| Record tampered between slice and verify | **Verify F0, no write, descriptor stock** (the record check exists for exactly this gap) | Abort; re-prime |
| Verify memcmp mismatch (span corrupted / evicted + refilled) | **Verify F0, no write, descriptor stock** | Abort (window-missed grade); power cycle |
| Death inside a slice round (fault in the masked window → the pinned fatal spin, T-414) | S1/S2-shaped: section may be RW, span torn — **RAM only** | Power cycle / battery pull; L1 rebuilt from flash, stock key refilled from NAND. **H13 is not needed and not called on.** |
| Death between rounds | No state to die in: the descriptor is stock between every pair of rounds (the acceptance gate) | Power cycle (optional) |
| Wrong PA / kernel span / straddle (driver side) | `check_pa_window` refuses before any round is armed (mutants gated) | None needed |
| Early-refusal / no-op path (counter guard) | **Exits the tail with `lr == 0x4005C6F0` intact** (no lr write, no mask — the save is restored or never written; sentinel gate asserts) | Not a failure |

**Could a mistake stop the APP before USB/PTP comes up?** The
payloads run only inside the armed 0x1008 hook invocation, long
after boot/USB are up; they contain no APP-slice byte changes
(this is an H12 payload rebuild, not an APP patch — no APP
integrity check, backdoor checksum or first-stage sum is
disturbed, because no APP/flash byte changes at all). The wedge
class that remains is the established in-round fault spin
(power-cycle recoverable, RAM-only), unchanged in kind — with the
`lr` mechanism removed by construction and the **live-entry
restore the wedge correlate now being tested unconfounded**
(the first lr-fixed live-entry sample; T-441's naming; T-442's
§6 leaves the choice to the owner — they are NOT unanimous; the
decision is the owner's). H13 does not cover a payload fault; the
recovery for every row above is the power cycle, as the design's
§3.4 proves.

**Disable without reflashing:** yes, trivially — the payloads are
volatile window bytes placed per round and the hook is restored
per round; not placing them (or power-cycling) is the disable.
Nothing persists in flash by construction.

**Known residual (stated, not fixed by this build):** the
gadget-phase double restore is unchanged — the gadget-phase
failure paths (`GADGET_FAIL`) call `restore_and_verify`
explicitly before returning, and the `finally` calls it again
(a gadget-phase path, not a payload-phase path: verified as a
residual by the T-444 driver-attacks test at exactly 2 restore
calls, never an unverified restore).

**Joint coverage (critic residual 1 — stated explicitly):** the
property "a non-owner or garbage 451 B key is caught before it
reaches the link" rests on the **wrapper's `owner_pub.pem`
SHA-256 pin** (pre-link, exact-byte) **plus the driver's pre-link
`_spki_ok(owner_pem)` check** (pre-swap rc 6, parse validity)
**jointly.** The pin detects a replacement key (byte identity);
`_spki_ok` detects a non-SPKI 451 B (parse validity); the
two-directional offline candidate verify does NOT substitute for
the pin (a replacement key passes it). The post-swap SPKI reread
gate still exists in the delegated REREAD/DOUBLEREAD legs — the
loss in the T-440 package was the **pre-swap** gate only (T-442
§4.1/§5.5). No single component alone is claimed to give the
property.

## 3. Co-defect fixes (Rev 2, all applied and gated)

| Rev-2 fix | Implementation | Gate |
|---|---|---|
| `dsb sy`/`isb sy` (0xF57FF04F/0xF57FF06F) | Payloads use the hint forms (byte-exact census asserts; no SBZ MCR DSB/ISB form remains) | G1 (raw-word census at every barrier site) |
| `lr` sentinel preservation gate + clobber mutant | Emulator initialises `lr = 0x4005C6F0`, asserts at the tail on **every** exit path (acting, guard, every refusal); the mutant corrupts the entry save → caught | G3 sentinel block (incl. defective-payload controls: t437_slice/t437_verify/t440_alias/t433_swap_p2 caught; clean p1/t422 baseline logic) |
| `TableConstructionRefused` single class, no fork | `TableConstructionRefused = D437.TableConstructionRefused` (one class; delegated, never re-defined); all descriptor lookups inside handlers | G5 (identity test) + a refusal test in the driver's `simulate()` (pre-arm PREARM_REFUSE / False, no escape) |
| `_spki_ok` pre-swap + wrapper `owner_pub.pem` SHA-256 pin | `real_run` checks `len != 451 or not _spki_ok → rc 6` pre-link; the wrapper pins `owner_pub.pem` at `14a06c83…` pre-flight | G5 (`_spki_ok` garbage refusal) + the wrapper pin self-check (below) |
| Complete imported-file pin set in the wrapper | 10 pins: both payloads, t443_driver, the delegated t437_driver (`90330acd…`), read `79f8e71d…`, sweep `468c6a1b…`, candidate build `606f629b…`, resigned stock `866dbd8d…`, tool `5cc2c9b5…`, owned key `14a06c83…` | Pin self-check green (below) |
| READ_RESTORE immediate break | `leg_reverify`/`leg_reread`/`leg_doubleread` return on the first `READ_RESTORE` (no further camera traffic after a failed hook restore) | G5 (fake `_read_span` proves exactly one call before abort) |
| `run_round` timing fix + no double restore | `t1` taken **after** `warm_pop()` + the status read (the real end wall — the old code timed the pop out); the two explicit `restore_and_verify` calls on the ARM_FAIL/POP_FAIL payload-phase failure paths removed (the `finally` performs it) | Pgcc consistency test in G4 (timed advance → CEILING now fires if the pop exceeds 30 s) + review |
| `SURGEONS` — nothing | — | — |

## 4. Evidence (gates, counts, mutants)

```sh
.venv/bin/python3 scripts/patches/t443_swap_build.py   # slice 468B 03ca7e22… / verify 324B 7d57610c…
.venv/bin/python3 scripts/patches/t443_gates.py        # 106 PASS, 0 FAIL (deterministic)
.venv/bin/python3 scripts/patches/t443_session_driver.py --simulate  # 19 pass, 0 fail
.venv/bin/python3 scripts/patches/t443_fake.py         # leg_swap PASS (fake-link, real transport)
```

- **G0 (historical control):** the L-based flip of the T-437
  census — `raw_mcr` keyed on `(opc1, L, CRn, CRm, opc2)` tuples —
  **FAILS both frozen payloads** (`ICIALLUIS` present, zero ISB),
  and **PASSES** the rebuild (maint quintet now
  `[DCCMVAU, DSB_SY, TLBIMVA, DSB_SY, ISB_SY]`, census byte-exact).
  No SBZ MCR DSB/ISB form (`Rt != 15`) remains anywhere.
- **G3-sentinel (the lr gate):** every exit path of both new
  payloads asserts `lr == 0x4005C6F0` at the tail (acting-success
  status 1, counter-guard refusal, E1 refusals, F1 restore-failure,
  F0 memcmp-fail, verify E1). Controls: **the sentinel gate catches
  the defective payloads** — t437_slice (`lr = 0x40E4F074`),
  t437_verify (`lr = 0x0000000A`) (emulation), t440_alias
  (`lr = 0x40E4F070`) — and an `lr`-clobber mutant flipping the
  entry save (`str lr,[ip,#0x2C]` → `str r0,[ip,#0x2C]`) is caught
  (internal clobbers leak to the tail). This is the structural fix
  to the X124 emulator blind spot: the gate assumes nothing about
  "no lr writes"; it **observes** `lr` at the tail.
- **G4 (dynamic emulation, R40 + R60):** per copy: S1/S2 status 1
  with the slot **stock after every invocation** (the owner's
  acceptance gate), slice bytes == the PEM slices, record ==
  stock, **tail `lr == 0x4005C6F0` on every invocation**;
  dynamic MCR traces exactly `[DCCMVAU,DSB_SY,TLBIMVA,DSB_SY,ISB_SY,
  DCCIMVAC×k, DSB_SY,ISB_SY, DCCMVAU,DSB_SY,TLBIMVA,DSB_SY,ISB_SY]`
  (k = 6/3 for R40 S1/S2, 7/3 for R60 S1/S2); verify zero-MCR, no
  L1/span stores, full span == PEM; r4–r11 untouched; sp
  preserved; tails `0x4005B8C4`. Failure cases: tampered record →
  VERIFY F0; corrupt span → F0; not-live (remapped L1) → slice E1
  with **zero L1 stores**; dropped writes → VERIFY F0;
  failed restore → **F1 with the restore STR before the status
  store** (restore-first); double-entry (counter preset) no-op
  with `lr` still sentinel. Address/base mutants that bite:
  L1-base+4 → ≠1; OUT-base+4 → ≠1; magic+1 → E1;
  counter-guard+1 → ≠1; tail+4 → wrong final pc; alias-OR is N/A
  (live-entry route): remap-word+1 → VERIFY F0; REQ PA+1 → E1;
  REQ stock+1 → E1; REQ src+1 → VERIFY F0; REQ slice-len+1
  (off+len>451) → E1; **REQ len=0 → E1 (in-payload len>0 kept)**;
  **REQ straddle-PA → E1 (in-payload straddle kept, zero L1
  store)** — every load-selected branch has an address/base
  mutant, not only a branch flip.
- **G5 (driver gates):** fail-closed; new go string
  `OWNER-GO-T443-DRYRUN`; slice arithmetic 336+115=451; 6 slice
  legs; `simulate()` 19/19 (incl. refusal tests: pre-arm catches
  a refusal → PREARM_REFUSE; `live_slot_invariant` → False; and
  every slice-REQ refusal mutant); single `TableConstructionRefused`
  class; `_spki_ok` garbage refusal; **READ_RESTORE break** at all
  three legs (fake `_read_span` proves exactly one call before
  abort).
- **G6 (manifest):** hashes/sizes match the files; payload bytes
  git-ignored.
- **Fake-link (t443_fake.py):** `leg_swap` through the real
  `run_round` transport (warm/gadget/payload pops, pre-arm read
  rounds, per-round hook restore-and-verify) on the fake RAM world:
  **SWAP_OK, 6/6 rounds OK, both spans == owner PEM, both slots
  stock, and the harness asserts `tail lr == 0x4005C6F0` on every
  payload pop** (a pop executing a clobbering payload would fail
  the harness).

## 5. Wedge readouts (leg-qualified — the critic's E1, carried in the go request)

- **If the SLICE leg completes:** not a single-variable experiment
  (the SBZ re-encoding and the scratch-register changes ride
  along; the causal attribution rests on P1's exoneration of the
  SBZ encodings + the complete `lr` mechanism, stated at n=1) —
  the `lr` hypothesis strongly supported as the wedge cause; **and
  the live-entry restore is exonerated on this round and this boot
  — the n=3 confound broken** (scoped: one round, one boot, n=1);
  the sitting's success criterion achieved on the simpler route.
- **If the SLICE leg wedges:** the `lr` hypothesis is refuted as
  sufficient — the wedge lives elsewhere in the swap class (the
  correlate resurrects as a candidate, or a third factor); Option 2
  (alias, lr-clean) becomes the natural next ask.
- **A READ-leg wedge instead leaves the slice class untested
  (INCONCLUSIVE) and the decision unchanged** (the run-5 warm-pop
  precedent keeps the unexplained class in scope for any leg).
- **"Completes" means:** the swap leg completes (6/6 rounds OK
  with restores PASS) *and* REREAD/DOUBLEREAD pass *and* the owner's
  terminus (O-SEEN via the button card); not merely a pop
  returning. A wedge in the slice leg **refutes `lr` as sufficient
  — the LED/abort-class associations are PROVISIONAL (two
  samples) and the per-boot VA-0 state is UNKNOWN** (attributed by
  the packages, not proven here); the clobber is scoped to the
  ACTING paths (early pre-check refusals are clean in all payloads).

## 6. The relocation trap (tooling note — no silent absorb)

The build's raw `.text` extraction (borrowed from the T-437
builder) **silently shipped a broken `bl`**: in this environment
Apple's clang emits `bl maint` into the relocatable object with a
placeholder `imm24 = -2` (a branch to the call's own address) plus an
`R_ARM_CALL` relocation record; raw extraction would have produced a
payload that loops forever at the first call. The builder now
**applies the R_ARM_CALL relocations** while extracting `.text`
(imm24 = `(sym_offset − (call_offset + 8)) >> 2`, cond/link bits
preserved), verified by the capstone cross-decode in the gates
(`bl #0x40e4f088` at both call sites). The trap was caught by
independent capstone decoding, not by a gate — the honest lesson
belongs in this record: **call instructions into helpers must be
decoded back (capstone did; a second decoder is required when the
built bytes are read through a second path).** The `adr` form used
by T-437 avoids relocations; the `bl` form needs them handled.

## 7. What the validator should look at hardest

1. **The sentinel gate's assertion points:** it asserts `lr` at the
   `ldr pc` tail via the machine's `tail_lr` — confirm every exit
   path passes through `exit_common`'s restore (guard-fail, each
   refusal, success) and that the assertion cannot pass vacuously
   (the pool-negative control in T-442's test covers the "no tail
   found" case; the emulation gate covers live clobbers).
2. **The `bl` call convention:** `bl maint` writes `lr` internally
   (relying on the entry save) — **confirm every path that calls
   `bl` is downstream of the entry save** (the save is the second
   instruction, before the guard, so yes — but the validator
   should independently trace it).
3. **The PoC line counts (live VA).** The PoC MVA is the live VA,
   as in T-437; the dynamic trace counts are k = 6/3 (R40 S1/S2)
   and 7/3 (R60 S1/S2), gating on `expected_lines`.
4. **The joint-coverage statement (§2):** the wrapper pin +
   driver `_spki_ok` must be code-read against the actual
   `real_run` order (the check runs before `io.generation()` /
   any camera op; nothing else loads the key first).
5. **The wrapper pin delta:** all ten pins match the files at the
   final commit; the payload SHA pins in `leg_swap` duplicate the
   wrapper pins (defense in depth, not a substitute).

## 8. Handoff

The artifact hashes are in §1 (payloads) and the manifest
(`build/payloads/t443-manifest.json`, git-ignored). **The chain the
lead owns next: independent validation (fresh decoders, the
sentinel gate independently re-proven, the attack on the
`bl`-relocation claim in §6) → plan-critic → the fresh
`OWNER-GO-T443-DRYRUN` request on exact pins** (`.brn` guard +
day-of attestation + wedge protocol standing; NO INSTALL under
any outcome). **The wedge cause remains UNKNOWN until tested
without the `lr` bug — this rebuild is that test, because the
`lr` fix is verified statically and the live-entry restore has
never run without `lr` clobbered. If the slice leg completes, the
n=3 confound breaks (one round, one boot, n=1); if it wedges,
`lr`-only is refuted as sufficient and Option 2 (alias, lr-clean)
is the natural next ask; a read-leg wedge leaves the class
untested (INCONCLUSIVE).**

*Offline, build-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record. No Linear/Notion writes; no
firmware bytes changed; nothing executed on any camera; no
`tools/h12/` or driver-of-record edits (the T-437 driver/wrapper/
frozen payloads are byte-untouched; the T-443 driver/wrapper are
the new files above).*
