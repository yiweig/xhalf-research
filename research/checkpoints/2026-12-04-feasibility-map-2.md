# The X half (X-HF1) execution & recovery feasibility map — second checkpoint, 2026-12-04 (evening)

> **SUPERSEDED BY CHECKPOINT 3 (dated 2026-12-06):** `research/checkpoints/2026-12-06-checkpoint-3.md` is the current self-contained phase record — the re-aimed goal, the reconciled decodes (the two-case F115 argument), the S1/S2 scope statements, the corrections ledger (incl. this map's bit-1 read-back correction in §5), and the operational state. This map is retained as history; read it only on need.
>
> **This map SUPERSEDES `research/checkpoints/2026-12-04-feasibility-map.md`** (the morning
> map, whose dated correction note remains valid history). It closes the 2026-12-04 phase: the
> tooling audit and its fixes, the bit-7 adjudication, the H13 regrade, and the DRAM-strap
> derivation. It is written to be read standalone, six months from now, without the runbook,
> Linear, or any conversation. It summarizes and cites; it re-investigates nothing.

> **CORRECTION NOTE (dated 2026-12-04, evening; X113/XHF-550, per T-324/T-325 @ `12b4563`/`016b77e`).**
> The m4c continuation image's copy loop is broken (0 words copied per round), so the T-289c
> rounds 2–9's all-zero captures are the HOST PRE-STATE, not PA-0 content. Affected phrases in
> this map, read them narrowed: §3's Finding F109 basis line ("PA `[0,0xC60)` reads successfully
> … then zeros" → the vectors-then-zeros stand for `[0,0x160)` only; `[0x160,0xC60)` is
> UNREAD); §4's "the C' rounds' PA-0 reads (zeros at runtime, including `0xB34`)" → only
> round 1's `[0,0x160)` is a real read; §7's boot-ROM row ("~0x2C vector words visible at
> runtime, zeros elsewhere incl. `0xB34`" → visible at runtime only through `0x160`; beyond
> that UNREAD). Round 1's 44-byte vector table is REAL (the base m4 image, sound). The static
> legs everywhere stand; the H13 grade is unaffected.

**Citation conventions (unchanged).** `FNN` are Findings (confirmed) and Failures
(overturned/corrected) on Linear team `XHF` — the two sequences are independent (`Finding F107`
= XHF-537 is not `Failure F107` = XHF-521). `TNN` are tasks; evidence lives in
`research/disassembly/T-XXX*.md` (analyst), `research/validation/T-XXX.md` (independent
validator), `tests/tXXX-*.py` / `scripts/disassembly/tXXX_*.py` (deterministic, hash-pinned),
in `yiweig/xhalf-research`. `SNN` are the live-session log sections
(`research/runbooks/h12-live-session-log.md`). **Grades:** CONFIRMED / PROVISIONAL / UNKNOWN /
DETECTED. **BASIS:** LIVE (observed on the owner's camera in an owner-gated round) /
STATIC+VALIDATED (independently re-derived from pinned bytes by a second agent with its own
decoders) / STATIC (single analyst).

**Inputs (unchanged).** Four `FPUPDATE.DAT` containers under `firmware/original/` (2.00 =
`3c1c6629…755d68`, 165,795,434 B); the two approved 2.00 slices under
`firmware/extracted/2.00/`: the first stage/updater (`4bdcdb06…`, 666,112 B) and the main
application (`80350bd2…`, 14,910,464 B); `VA = 0x40000000 + slice offset` (PROVISIONAL by
origin, live-anchored: the computed window descriptor measured exactly — S33; the whole APP
span identity-mapped at runtime — Finding F99 / T-272 `5a3c12b`).

---

## 1. Summary

**H12 — host-supplied code in RAM only: YES, live-proven, bounded** (unchanged from the first
map; the audit below upheld every live claim). The volatile, application-dependent chain —
`EnablePTPAP.txt` arming, vendor op `0x1027`, two redirected VFS hooks, a card-pop or ordinary
`0x1008` trigger, code at `0x40E4E900` — has also read the CPU registers, both MMU levels, a
bounded Normal-memory range, and PA 0, with restore-verify on every round. It is not a recovery
route and was never used as one.

**H13 — recovery independent of the installed main: YES as a validated static model —
CONFIRMED-static, scoped — deliberately not live-demonstrated** (owner-approved regrade,
2026-12-04 evening; XHF-27). On this unit (blank strap name, T-300), a failed main boot reaches
the card path, and a non-empty raw `D:\firmware.brn` is loaded by the generic loader
`0x4000F270`'s plain-file arm with **no content check**, DMA'd to `0x40000000`, and entered at
`0x40000200` **in the same CPU/MMU/IRQ state as a normal `:DEF_FW2` boot** (the only difference:
`[0x10004054]` bit 1). The stock 2.00 APP slice as a raw file **fits the first stage's heap**
with an ~18.6× margin at this unit's DRAM size (F = 16, §4). Repair afterwards is the ordinary
`FPUPDATE.DAT` update from the running APP. What it is **not**: live-demonstrated — no
software-settable, volatile, power-cycle-cleared channel steers a healthy camera into the card
path (T-316/T-318), and the only safe bench is the UART monitor's `boot <file>` command, an
owner hardware decision. The card ISP is **not automatic** on this unit (Failure F107).

**The camera's state today:** stock and un-armed (unchanged since S65); a power cycle returns
it to stock; the one persistent side effect of the whole live program remains the closed
2026-11-30 COLDDATA re-stamp (S18–S20, Failure F63). No firmware was ever flashed; no NAND
write was ever issued; no `.brn` file was ever staged; no monitor command was ever issued.

---

## 2. The 2026-12-04 phase: the audit, the corrections, the fixes

Plain language: before trusting the recovery map, the phase opened with an adversarial audit of
our own tools and records. It found three real errors — all now recorded as Failures and
corrected — and it hardened the live-session machinery so the next round cannot repeat them.

- **Failure F107 (XHF-521) — the routing falsification.** "The default `D:\firmware.brn` routes
  to the card ISP" is FALSE on this unit: with the blank strap name (T-300, live), the default
  name goes to the **generic boot loader `0x4000F270`** — a volatile boot of ANY non-empty file,
  no content check. The ISP route needs a strap-supplied `.brn` name. Upheld by a third blind
  audit (T-310, XHF-526). Evidence: `7b70714` (audit reconciliation), the morning map's
  correction note.
- **Failure F108 (XHF-522) — the ISP reject scope.** "A rejected container returns before any
  write-shaped call" was over-generalised: the ISP's DRAMPAR3 reject (rc 0xF) can FOLLOW
  write-shaped calls. The reject-before-write statement holds only for the checksum,
  storage-type and first-pass size-fit rejects.
- **Failure F109 (XHF-531) — the checksum guard.** The T-302 checksum guard at `0x400183D4`
  accepts early (Z is taken from the word adds before the 1–3 tail bytes are summed); the four
  owner containers pass the full check anyway. Repo notes at `afa4e82`.
- **The audit set:** the blind evidence audit T-304 (sealed `e8fc93a`, reconciled `7b70714`),
  the negatives inventory T-305 (`c60ac38` — every "no writer / no caller / absent" claim with
  its scanner and blind spots), the driver-safety audit T-306, and the mutant-gate retrofit
  T-311 (XHF-527) that re-proved T-297/T-300/T-302's surviving claims under the new gate.
- **The fixes:** T-307 (the driver defects D1–D8 closed; the sign-off with conditions),
  T-313 (XHF-529; the owner-approved C-3/C-4 — re-guard after every mid-session reconnect, and
  the widened ABI write-set classifier; `33ab233`, sign-off `a86c248`), T-314 (XHF-530; the
  broken record scripts fixed, the byte-only strap decode, the Failure-F107-gate read-mutants for D7–D19;
  `34e9246`, re-check `452aa4b`).
- **The bit-7 adjudication — T-312 (XHF-528), validated `f697f87` (no claim falls).** The live
  read `0x10004054 = 0x0100` (bit 8 set, bits 7/1 clear) against the success-path RMW that sets
  bit 7 narrowed to: a non-held actor in the write-to-read window (the `0xB34` interval) or
  write-as-next-boot-request / read-as-current-latch semantics. Three refined facts: the
  mask-0x82 value is arm-dependent (`0x82` only on `:DEF_FW2`), the RawCBoot class field is
  descriptor bits [30:28], and the APP gate's bit-1 read-back reads 0 on this unit (which arm
  ran stays INCONCLUSIVE; the literal `:DEF_FW2` arm disfavoured). **The boot model (Finding F100, Finding F104, T-297)
  stands, refined not overturned.**
- **Record hygiene:** the T-300 validation suite's 46 stale-image checks (the T-311-era image
  epoch) were marked **expected failures, not retired** — the suite is now plainly green
  (278 checks, 0 FAIL, 46 xfail; `3dd847b`), with an `XPASS` (a re-epoch) going red.

---

## 3. H13 — the regraded answer and its basis

The owner-approved wording (recorded verbatim on XHF-27; the README carries the owner-facing
version, `21dd1d8`):

> On this unit (blank strap name, T-300), a failed main boot reaches the card path, and a
> non-empty raw `D:\firmware.brn` is loaded by `0x4000F270`'s plain-file arm with NO content
> check, DMA'd to `0x40000000`, and entered at `0x40000200` in the SAME CPU/MMU/IRQ state as a
> normal `:DEF_FW2` boot (the only difference: `[0x10004054]` bit 1). The stock 2.00 APP slice
> as a raw file fits the first stage's heap. Repair afterwards: the normal FPUPDATE.DAT update
> from the running APP. The card ISP route is NOT automatic on this unit (Failure F107).

**BASIS, per leg (all STATIC+VALIDATED):**

| Leg | Result | Evidence |
|---|---|---|
| No content check; entry `+0x200`; every return 1 | CONFIRMED | T-308 (XHF-524, `9996f3f`) + validation T-309 (XHF-525, `9295561`) |
| The heap bound: memBig `0x4012CC80`, usable `F*0x2000000 − 0x12D0C0`; the 0xE38400 file's demand `0x1B5ED80`; fits F ≥ 1 fresh / F ≥ 2 leaked; **F = 16 on this unit (§4)** | CONFIRMED (geometry corrected) | T-315 (XHF-532, `f84016e`) + validation T-317 (XHF-534, `7ad9e8b`; 98/0, 50/50 read-mutants); the analyst's pre-correction numbers preserved as Failure F110 (XHF-536); promoted Finding F107 (XHF-537) |
| The `blx 0xB34(0x40000000,size)` call: reached before the jump; target **PA `0xB34`** (via the `0x0001D406` section at TTB `0x3F004000`), not the loaded image; **on the shared handoff every normal boot also executes** — no new card-path risk; the effect UNKNOWN (PA `0xB34` bytes unheld) | CONFIRMED chain / UNKNOWN effect | T-315/T-317 + T-292/T-296 (the PA-0 picture) |
| Handoff parity: 15-chunk DMA, set/way D-clean/D-invalidate, zero CP15 in the stub, entry state equal to `:DEF_FW2` except bit 1 | CONFIRMED | T-315/T-317 |
| The failure tail: one pass `0x40001094..C4` → the monitor; no retry, no halt, no flash write; the RTC-init once-guard CLEAR on this path; writes `[(5←3),(0←0xF),(0←0x0D),(0x57←0),(0x59←0),(0xD0←0),(0xC0←0)]`, **never the time bytes `RTC[0x10..0x15]`** — cannot reset the clock via the time bytes; the `0xC0`/`0xD0` chip semantics UNKNOWN | CONFIRMED (scoped) | T-315/T-317 |
| The official update is **in-place**, not flag+reset: menu → verify (`SUNP BURN FILE`) → the card-ISP engine inside the running APP → op-6 slot writes → **power-off**; the next boot is a normal cold boot over rewritten slots | CONFIRMED (chain corrected) | T-316 (XHF-533, `2672db9`) + validation T-318 (XHF-535, `9b08f86`; 107/0, 40/40 read-mutants); corrections as Failure F111 (XHF-538); promoted Finding F108 (XHF-539) |
| **No safe live-demo channel:** no volatile, no-persistent-write, power-cycle-cleared APP→first-stage channel into the card branch exists in the held bytes; `0x10001300` is a hand-off marker only (two `==0` gates, neither selects the card path); the APP has no live writer of `0x10004054`; the strap block has no writer in either image (V/UNKNOWN, until-power-off); the RTC record is consumed by the APP's own pre-boot gate, never the first stage | CONFIRMED (scoped) | T-316/T-318 |

**Hazards, restated.** The standing `.brn` rule is absolute: on a failed boot, ANY non-empty
`firmware.brn` is executed, with no content check. The recovery image is the **raw APP slice**,
NOT a renamed `FPUPDATE.DAT` — the loader would jump into the container at its `0x200` offset
as code. Reaching the card path requires a failed main boot (not to be caused deliberately) or
the UART monitor's `boot <file>` (owner hardware decision).

---

## 4. The camera's memory and boot map (current)

- **DRAM: 1 GiB, strap F = 16** — derived from the committed runtime L1 map
  (`research/captures/l1-map-complete.json`, sha `a3a49196…`, captured live by T-272 / Finding F99,
  `5a3c12b`): exactly 1024 contiguous identity 1-MiB sections at L1 indices `0x400..0x7ff`
  (VA==PA `0x40000000..0x80000000`), no holes, nothing mapped above `0x800`. The map is the
  running APP's; the APP reads the 5-bit strap (`0x10015000+0x872`, `&0x1F`, `<<26`) as
  F × 64 MiB ⇒ **F = 16**; the UPD's deliberately halved reading gives the first stage's pool
  `F×32 MiB − 0x12D0C0 = 0x1FED2F40` (510.8 MiB). Script:
  `scripts/analysis/dram_size_from_l1map.py` (`344588b`; 11/0, two byte-identical runs). The
  **heap spill residue is MOOT for this unit; the enumeration was NOT run** (owner item 3).
  Corroboration: the FCC internal photographs show a 1-GiB DDR3L part (model-level link
  PROVISIONAL). BASIS: LIVE (the map) + STATIC+VALIDATED (the strap semantics, T-317).
- **The boot selection (F104, XHF-507):** `[0x10001300]` two `==0` gates enable the boot;
  six RawCBoot records then `:DEF_FW2`; bit 7 of `0x10004054` or the strap+button state skips
  to the card path; a bad NAND RSV header suppresses the auto-boot; the card continuation:
  blank strap → `0x4000F270` (plain file) — a strap-supplied `.brn` name → the card ISP.
- **The runtime map has no PA-0 entry** (T-272): PA 0 / the boot ROM is not reachable through
  the runtime L1 map; the C' rounds' PA-0 reads (zeros at runtime, including `0xB34`) went by
  the payload's own mechanism, and T-296 holds that a runtime read cannot show boot-time
  content — which is why the `0xB34` service's effect stays UNKNOWN and the low-page capture
  was declined by the owner.

---

## 5. Hazards and standing rules (unchanged in force, two sharpened)

1. **The `.brn` rule (absolute):** the camera's SD card must never hold a `*.brn` file. On a
   failed boot ANY non-empty `firmware.brn` is executed with no content check (this map's §3
   makes that stronger, not weaker: it is now *validated* that there is no content check).
2. **The ISP reject-after-write hazard** (Failure F108): never treat an ISP reject as
   proof-of-no-write.
3. **The checksum guard's early-accept quirk** (Failure F109): the guard accepts early on
   word-aligned sums; the four owner containers pass the full check.
4. **The recovery image rule:** the raw APP slice, not a renamed container.
5. All live sessions stay behind the owner's gates, the pre-flight `.brn` guard, the
   restore-verify, the drain rule, and the day-of go.

---

## 6. The driver-safety state (the live tooling)

- The t306 mutation-control suite: **145/145**, twice byte-identical (output AND JSON, 27,090
  recorded runs); the 20 revert/mutation controls all bite.
- **C-3 (re-guard after every mid-session reconnect, fail closed):** 0 arms after a
  mid-session card change (was 8); guard-failure and armed-slot refusals asserted as
  properties.
- **C-4 (the widened ABI write-set classifier):** all DP/MOVW/MOVT/MRS/CLZ/BLX-reg/multiply/
  SWP/exclusive/load/store/LDM-STM/branch/copro write classes covered; capstone agreement on
  850 code words across the pinned images, 0 disagreements; the directed corpus 31 must-flag /
  11 must-not, 0 missed / 0 FP. Every arming preflight runs the widened in-process gate.
- **Standing future gates (recorded, not blocking):** C1 — widen `tests/t300-abi-gates.py`
  before any new image joins its IMAGES list; C2 — the older live scripts
  (t272/t280/t287/t288/t289c_rounds/t289_cprime_round1) need the same guard + generation
  plumbing before any live reuse.
- The T-300 validation suite is plainly green (278/0/46-xfail, `3dd847b`); the drivers are
  re-pinned and probe-verified (T-314 `452aa4b`).

---

## 7. What remains UNKNOWN, and why

| Unknown | Why it is open |
|---|---|
| **The boot ROM** | Unheld; ~0x2C vector words visible at runtime, zeros elsewhere incl. `0xB34`. The low-page capture was declined by the owner (T-296: a runtime read cannot show boot-time content). The UART boot log or a ROM image needs an owner hardware step. |
| **Whether the APP runs when entered via the card path** | It is entered 0x40000000 below its link address; no held stage has taken this path; the entry-state question is exactly what the UART `boot <file>` bench would decide. |
| **The `0xB34` service's effect** | Target identified (PA `0xB34`); its bytes are in no held slice; on the shared handoff, so bounded risk, but functionally unknown. |
| **The RTC `0xC0`/`0xD0` chip semantics** | No datasheet; the failure tail writes them; whether they can indirectly affect the clock is UNKNOWN (the time bytes are provably untouched). |
| **The `0x10004054` write-vs-read semantics** | T-312's residue: a non-held actor (the `0xB34` interval) or write = next-boot request / read = current latch. |
| **The RawCBoot record writer** | The consumer is confirmed; the rawC setter is ALIVE (six registering callers — T-318 corrected the "unreferenced" reading), so whether the official update rewrites the boot records is OPEN (the registrar-order trace, deferred by the owner as not load-bearing). |
| **The warm-vs-cold reset class** | The reset primitives are mapped (`[0x1000003C]=1`, the `0x12345678` hook gate, power-off `0x400470CC`); their reset classes are not decidable from held bytes. |
| **The strap bit-8 meaning** | No consumer at any of the 55 accessor sites (Finding F106, XHF-515). |
| **`:DEF_FW1` vs `:DEF_FW2` on stock; the FW2 size tie** | The bit-1 read-back (0) disfavours the literal `:DEF_FW2` arm; INCONCLUSIVE; the verbatim-header size tie stands. | (Dated correction 2026-12-05, Finding F116/T-339 upheld: **the bit-1 read-back argument is UNSOUND as an arm discriminator** — the boot's own `0x4000FB3C` RMW (mask `0x82`) must have set bit 7, yet T-300 reads bit 7 clear with no held code clearing it: an unheld agent cleared the low byte. The literal-FW2 exclusion correctly rests on `[hdr+0x20]=0`; the size tie is RESOLVED by the op-4 verbatim header copy — `:DEF_FW1` size = `[hdr+0x1C]`, `:DEF_FW2` size = `[hdr+0x20]`; and the card-path question no longer uses arm discrimination at all, per Finding F115.) |
| **The T-279 wedge** | A read-only GetObject probe once wedged the camera; cause UNKNOWN; the drain rule governs. |

---

## 8. Lessons — what the audit caught and why

- **The Failure F107 address/base mutant gate.** The routing claim passed two validations before it
  fell, because those validations mutated the *branch* and never the *compared ADDRESS/BASE*.
  Since T-311 every selecting compare/load gets a mutant that changes **what is READ**
  (address/base/offset/displacement/literal) and the check must fail on it — retrofitted to
  T-297/T-300/T-302, and applied throughout T-315..T-318 (50/50 and 40/40 read-mutants bite).
  The same lesson recurred at a smaller scale in T-317 (the analyst checked branch structure
  where the argument *flow* carried the `+0x126C` the heap numbers needed — the validator's
  argument-flow re-derivation caught it, Failure F110).
- **The ABI write-set gate.** A green emulation is not proof a payload writes only what it
  claims: the audit found ten write classes the old classifier missed (C-4's widening), and a
  latent analyst decode error (BLX `H` vs `H<<1`) that had been unused but wrong. All pinned
  images now pass a capstone-agreed, corpus-tested write-set gate before any arm.
- **The commit-hygiene rule.** `b9ecae8` claimed completions its script had not verified (the
  commit ran on a non-zero exit); corrected by `82e7980`, and the rule is now standing: **a
  commit step runs only if every script/suite it depends on exited 0** — held in every commit
  of this phase (the gates ran under `set -e` before each commit).
- **Keep the recorded evidence runnable.** The 46 stale-image checks were marked as expected
  failures rather than deleted: the record stays inspectable, the suite is honestly green, and
  a future re-epoch (an unexpected XPASS) goes red instead of silently rotting.
- **Blind audits earn their cost.** T-304/T-310 falsified two load-bearing statements (Failure F107,
  Failure F108) that two prior validations had passed; the negatives inventory (T-305) turned "no
  writer" claims into scoped, scanner-named facts. The phase's headline regrade would not
  have been credible without them.

---

## 9. Next decisions for the owner (ranked)

1. **The boot-ROM location search** — chipset/documentation line and board pads; names H13's
   one unheld dependency. Offline, no device risk.
2. **The UART hardware decision** — the **only route to a live demonstration** of the H13
   card-boot model (the monitor's `boot <file>` enters the same function) **and the only
   direct view of the unheld boot ROM**. Physical, the owner's hands.
3. **The optional `RawCBoot` registrar trace** — static, offline; would decide whether the
   official update rewrites the boot records. Useful context, not load-bearing for H13;
   queued only on request.
4. **A pause** — the board is reconciled, the camera is stock, the H13 model is validated to
   the entry-state question, and every remaining unknown has its next check named.

---

*Phase record: the audit T-303..T-306; fixes T-307/T-313/T-314; the bit-7 adjudication T-312;
the H13 closure T-315..T-318 (XHF-532..XHF-535); the regrade on XHF-27 (owner-approved); the
DRAM-strap derivation `344588b`; the README update `21dd1d8`; the t300 bookkeeping `3dd847b`.
Supersedes `2026-12-04-feasibility-map.md` (retained as history with its dated correction
note).*
