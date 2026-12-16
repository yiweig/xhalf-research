# T-440 Tier-1 Build Report — the alias-route swap build (owner's ladder decision (c))

**Task:** T-440 (Linear XHF-684). **Role:** `patch-engineer` (Tier 1:
build only, NEVER deployed; nothing sent to any camera; bytes out of
git in `build/payloads/` only). **Date:** 2026-12-16. **Spec:** the
T-439 alias design (`research/patches/T-439-alias-design.md` +
`scripts/patches/t439_alias_establishments.py`, commit `b713838`),
the T-438/T-439 independent validation
(`research/validation/T-438-T-439.md`, commit `4f515d4`), the T-437
pipeline build (`t437_swap_build.py`, `t437_gates.py`,
`t437_session_driver.py`, `t437_live_wrapper.py`, `tests/t437_fake.py`),
the T-438 decode (`scripts/disassembly/t438_decode.py`), and the
owner's decision (XHF-652, 2026-12-16, comment `5489d3e6`).

> **What this report is.** The alias-route payload + driver + wrapper
> + gates + fake harness built to the owner's six binding
> requirements, the gates that prove them (including the
> requirement-3 gate at both layers and the frozen-payload ICIALLUIS
> control), the emulation evidence, and the budget accounting.
> **Nothing here is represented as live-proven, flash-ready or
> deployable.** The frozen P1/P2 bytes are untouched; the T-437
> verify payload is **reused UNCHANGED** (see §3). The wedge cause
> remains **UNKNOWN**; the alias route's safety as a *sequence* is
> **INCONCLUSIVE live-only** (validation V6). This build does not
> resolve that — it builds the chosen direction to the validated
> design so the owner can decide on a full package.

## 0. The owner's premise, verbatim

The owner decided (XHF-652, 2026-12-16): **BUILD (c), THE ALIAS
ROUTE. NOT (a); (b) HELD AS THE NEXT DECISION ONLY IF (c) WEDGES.**
Carried verbatim as this build's premise:

- **Why not (a):** run-5 P1 already ran the same maintenance classes
  on the live entry after its remap STR and completed
  (`DCCMVAU/DSB/TLBIMVA/DSB/ICIALLUIS` vs (a)'s ISB) — low
  information for a sitting's wedge risk.
- **Why (c):** each component has a live precedent. The unused-slot
  map/unmap is C′ ×9 (masked, 0x124A). The write plus line-wise PoC
  clean through an RW mapping of Linux RAM is run-5 P1 (451 B,
  completed). The A7 D-cache is PIPT, so a same-attribute alias is
  coherent. The novelty is the combination plus the alias VA, and
  it removes the one step common to both hangs (the live entry's
  RW→RO restore). **THE RISK RECORDED ACCORDINGLY: UNKNOWN AS A
  SEQUENCE, COMPOSED OF LIVE-SAMPLED PARTS.**
- **The contingency:** if (c) wedges — stop, record, and bring (b)
  to the owner as its own decision.

The owner's six binding requirements implemented (verbatim in
substance): (1) the alias slot is verified unused (zero) on the
sitting's own boot by a pre-arm read before any table write; any
non-zero value → stop; (2) alias install and clear are C′-identical
in shape (masked; STR → maintenance → read-back-verify); the clear's
read-back must show zero, or F1-style loud abort; (3) the live
Linux-window entry is never written in any round; add a
decode/emulation gate asserting no STR to the live slot's address;
(4) per round: install alias → write a bounded slice via the alias
VA → line-wise PoC clean by alias VA → DSB/ISB → clear alias →
maintenance with ISB → read-back; no round ends with the alias
installed; (5) the VERIFY round (read-only, stock mapping) and no
SWAP_OK without it, as in T-437; (6) everything else as before: the
decoder rule, the `.brn` guard, the day-of attestation, the wedge
protocol (the exact round and phase recorded, no re-run that night),
a new log, sitting-1 scope, NO INSTALL under any outcome.

## 1. The change, stated exactly

| Artifact | File (committed) | Output (git-ignored) | Size | SHA-256 |
|---|---|---|---|---|
| Alias payload | `scripts/patches/t440_alias.s` | `build/payloads/t440_alias.bin` | **464 B** (8 B spare of the 472 B ceiling) | `e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249` |
| Builder | `scripts/patches/t440_swap_build.py` | `build/payloads/t440-manifest.json` | — | `0bd7d6a9f43d18d40356f376bf78d69399c8fa1f760463046e090024c2c8f6f6` (source) |
| Gates | `scripts/patches/t440_gates.py` | — | — | `eff16e3f631515bfc53b1282b3628c5024ffbd8447c78b1ccee30859e59e36be` (source) |
| Emulator | `scripts/patches/t440_emulator.py` | — | — | `7ff89504a7b9228b098faddd1175093c17edf020f8526fa9860f329300411269` (source) |
| Driver | `scripts/patches/t440_session_driver.py` | — | — | `afe0182d5a6572d32da573625b62ed5b5df8702f842c1f414239ba1bfbd8c1d7` |
| Wrapper | `scripts/patches/t440_live_wrapper.py` | — | — | `fb7c477b751e8bff75465d381559ca6b1c05167e978e12f4e6a0f5f9f1a85f7e` |
| Fake harness | `scripts/patches/t440_fake.py` | — | — | `c83bd5ecc8736f7faa5904bc7eae0fdb1df3b9817a400f8` (source) |
| Verify (reused) | `build/payloads/t437_verify.bin` (built by T-437) | reused unchanged | 316 B | `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda` |

*Path note:* the fake harness lives at
`scripts/patches/t440_fake.py` (the task text names the T-437
pattern); it mirrors `tests/t437_fake.py`'s vehicle contract. The
T-439 note of the environment denying `tests/` writes for this
role applies identically.

**What the payload does (per invocation, one bounded slice):**
counter guard → CPSR save/mask → pre-write gates (magic, total 451,
offset+length ≤ 451, low-12 ∈ {0, 0x33E}, `L1[live] == REQ+8` full
word, **`L1[0x3F004800] == 0`**; any fail → **E1, zero table
writes**) → record `L1[live]` at OUT+0x34 → STR `L1[0x200] =
(idx<<20)|0x15406` → **DCCMVAU → DSB → TLBIMVA(0x20000000) → DSB →
ISB(c7,c5,4)** (shared `maint` block; r3 = slot A, r2 = alias base)
→ write the slice at alias VA `0x20000000 + (PA & 0xFFFFF) + off`
→ PoC-clean that slice's lines (**DCCIMVAC** loop over
`[dstA&~63, dstA+len)`) → **DSB → ISB** → STR `L1[0x200] = 0` →
same maint quintet with ISB → verify `L1[0x200] == 0` (fail →
**F1**, loud abort) → status 1 → CPSR restore → tail `0x4005B8C4`.
**No invocation ends with the alias installed** (status 1 is stored
only after the clear + its ISB + the zero read-back — the T-437
acceptance rule, re-targeted at the alias slot).

**Barrier ordering, derived (stated as required):** C′ (T-289 §4.3,
validated T-290 T290-1) runs, per direction:
`STR → DCCMVAU (descriptor line) → DSB SY → TLBIMVA (alias MVA) →
DSB SY → ISB SY`, with DSB/ISB as the *hint* encodings
`F57FF04F`/`F57FF06F`. The T-438 decode independently established
the CP15-encoding forms (`MCR p15,0,Rt,c7,c10,4` = DSB,
`MCR p15,0,Rt,c7,c5,4` = ISB, `MCR c7,c11,1` = DCCMVAU,
`MCR c8,c7,1` = TLBIMVA) as architecturally the same DSB/ISB
operations (T-437 V1, T-436b). This payload uses the **CP15 forms
throughout** (T-437 tooling convention), in C′'s exact *shape*
(store → clean → DSB → TLB-invalidate → DSB → ISB) per direction,
with `TLBIMVA`'s operand the **alias VA `0x20000000`** (the entry
being invalidated is the alias's; the live VA's TLB entries are
never invalidated) and `DCCMVAU`'s operand the **alias slot
`0x3F004800`** (the descriptor line being cleaned is the alias's,
never a live slot's line — slot `0x200`'s 64 B line
`[0x3F004800,0x3F004840)` touches no live slot). After the data
write: `DCCIMVAC → DSB → ISB` (T-437's PoC tail), by **alias MVA**.

**Slice arithmetic (unchanged from T-437):** 451 = 336 + 115; per
copy **ALIAS1 [0,336) from PLACE, ALIAS2 [336,451) from OUT spare,
VERIFY**; 6 swap-phase RunRounds total. Max slice 336 B.

### 1.1 Layout-B budget accounting

Payload **464 B** at `CODE_VA 0x40E4EF10`, ending `0x40E4F0E0`
(writer-safe span ends `0x40E4F0E8`): **8 B spare** (2
instructions). The delta ledger vs the T-437 slice (468 B) is:

| Change | Δ bytes |
|---|---|
| Alias-zero in-payload gate (`ldr r3,=slotA; ldr r2,[r3]; cmp r2,#0; bne refuse_e`) | +16 |
| New pool word `0x3F004800` | +4 |
| Install: `mov r2,#0x20000000` for maint's TLBIMVA operand (no pool word — clang immediates) | +4 |
| Write setup: dstA via alias VA (`ldr PA; ldr MVA; subs; mov AS; add; ldr off; add`) | +12 |
| Clear verify: alias-zero only (`cmp r2,#0` vs stock-word load) | −4 |
| Reuse `r3` for the live gate read (no in-payload straddle now clobbering it) | −4 |
| **In-payload slice-straddle check dropped** (`mov lr,r3` + 5 instr) | −24 |
| **In-payload slice-length>0 check dropped** | −12 |
| **Total** | **−4 → 464 B** |

Two T-437 in-payload gates were **dropped** (never silently
absorbed; each is fully compensated by the driver, and the gates
suite mutants prove the compensation):

1. **Slice straddle** (in-payload). The T-437 payload had it; the
   alias payload does not carry it. The driver refuses every
   straddling PA before building any REQ: `check_pa_window`
   (`pa + 451 > section_end → ValueError`, called by
   `make_req_pem`/`make_req_slice`/`make_req_verify`), and
   `make_req_slice` additionally refuses any slice crossing the 336
   boundary. The payload's own `off+len ≤ 451` + low-12 checks
   remain, so no round can write outside `[PA, PA+451)` or outside
   the PEM source regions.
2. **Slice length > 0** (in-payload). The driver refuses
   `length ≤ 0` in `make_req_slice`. A length-0 REQ could not be
   built; had one been sent anyway, the payload would install →
   write nothing → clean → clear and report 1 for a no-op — but
   the driver never builds it, and the live window's transport
   readback (swap-leg write+readback) would catch a corrupted
   length on the wire.

Also dropped from the *payload* (kept at *driver* level): the
in-payload live-slot read-back at the clear (T-439 §7 step 8's
second half). Requirement 2 only demands the alias-zero read-back
in payload (F1); the live slot is verified by the driver's
per-round read-only invariant (requirement 3's layer iii) and the
unchanged verify payload's own `L1[live]==stock` gate.

### 1.2 Deviations from requirements / design (reported, never absorbed)

| # | Deviation | Where | Compensation |
|---|---|---|---|
| D1 | In-payload slice-straddle check not carried | payload budget (§1.1) | **driver** `check_pa_window` refuses straddling PAs before any REQ; T-437's Appendix C precedent for section checks living driver-side; mutants prove the driver refuses |
| D2 | In-payload `len>0` check not carried | payload budget | **driver** `make_req_slice` refuses `length<=0`; verify round would F0 a no-op |
| D3 | In-payload live-slot read-back at the clear not carried | requirement 2 only demands the alias-zero read-back; this removes T-439 step 8's second half | **driver** per-round read-only invariant (live slot == stock, requirement 3 layer iii) + the unchanged verify payload gates `L1[live]==stock` in-payload |

No other deviation: slice sizes, REQ layout, barrier shape,
refusal codes (E1/F1), the record semantics (OUT+0x34 = stock live
word, checked by the reused verify payload), and the `r0–r3+ip+lr`
register discipline are unchanged from T-437.

## 2. Requirement-by-requirement mapping

| Req | Implementation | Evidence |
|---|---|---|
| **1** alias slot pre-arm-verified zero on this boot; non-zero → stop | Driver `pre_arm`: round 1 reads live slot + **alias slot `0x3F004800`** + `span[0:344]` (352 B) via the read vehicle with the slot's own descriptor (`desc_for(0x3F004800)` → held `0x3F006401`, the 0x3F0 leaf); fails closed with `PREARM_REFUSE` unless `alias_slot_zero`. Also enforced **in-payload** (`ldr r2,[r3]; cmp r2,#0; bne refuse_e` before any table write) | `scripts/patches/t440_session_driver.py: pre_arm`; fake prints `pre-arm 0x7ce00000: {slot_vs_held: True, alias_slot_zero: True, ...} -> PASS` |
| **2** C′-identical install/clear; clear read-back zero or F1 | Payload shares one `maint` quintet for both STRs (C′ shape §1.1); masked (cpsid path); `bne refuse_f1` after clear + ISB (`mov r3,#0xF1`); F1 is a non-1 verdict → the driver aborts the copy (never reports OK) | gates G3: corrupt-clear → F1 with the clear STR before the status store |
| **3** live entry never written (two layers + driver invariant) | (i) decode-level STR census: every store classified (OUT / alias slot / alias-VA strb); the only table stores are the two alias stores at `0x0dc`/`0x150`, each fed by the `0x3F004800` literal load; no STR with `[r2]` base (live-slot reg is read-only). (ii) emulation: store trace across every invocation (both slices + verify, both copies) contains **no store to any live Linux-window slot** and the alias slot's 4 bytes are the only table-range stores. (iii) driver: after every swap round, `live_slot_invariant()` re-reads the live slot read-only and requires == stock | gates G0b (decode), G3 (emulation), G4 + fake (`leg_swap` aborts on invariant failure) |
| **4** per-round shape | Install alias → write bounded slice via alias VA → PoC clean (DCCIMVAC) by alias MVA → DSB/ISB → clear alias → maint with ISB → read-back; dynamic traces assert the exact quintet with TLBIMVA operand `0x20000000`, DCCMVAU operand `0x3F004800`, PoC operands the exact alias-VA lines; the alias slot is 0 after every invocation | gates G3 dynamic traces |
| **5** VERIFY leg + no SWAP_OK without it | `t437_verify.bin` **reused UNCHANGED** (316 B, `1b6877c5…`): its gates are live-slot==stock + record==stock (the alias payload preserves that record) + full-span memcmp through the stock live mapping; its REQ slice fields it ignores; `leg_swap` aborts on any non-1 verdict before reporting `SWAP_OK` | §3 reuse rationale; gates G3 (VERIFY status1 + span==PEM) + G5 (hash pin) |
| **6** decoder rule, .brn guard, attestation, wedge protocol, new log, sitting-1, NO INSTALL | Decoder rule: the CP15 census is L-based and structural, fails the frozen payloads (gates G0) and resolves dangling aliases by construction; the T-437 legs are reused so the `.brn` guard / ceilings / readback / log / wrapper-hash behaviour is the validated T-437 behaviour (driver pins, per-leg restores unchanged); the wrapper enforces payload/driver/candidate/tool hashes pre-flight and never opens a link on mismatch; no install paths exist anywhere in the code | gates G0 (control), the T-437 gate battery already credited |

## 3. Verify-leg reuse decision: REUSE UNCHANGED

The verify payload is **not rebuilt**: `build/payloads/t437_verify.bin`
(316 B, `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda`)
is byte-identical to the T-437 image the wrapper/go pin, because
the alias route does not touch what it reads or checks:

- it reads the 451 B span through the **stock live mapping**
  (`ldrb` loops over PA) — the live entry is never modified in any
  round, so its read path is identical;
- it gates `L1[live] == REQ+8` and the record `OUT+0x34 == REQ+8` —
  the alias payload's record is still the stock live word stored at
  the same OUT+0x34 offset before any table write (byte-identical
  semantics to T-437's slice);
- it performs zero CP15 and zero stores to spans (gates G1), so it
  cannot disturb the alias slot or the live slot;
- its REQ checks ([16]/[20]/[24]) are transport uniformity fields it
  ignores.

Any change would have been a rebuild with a cause; none is needed.
The wrapper pins it, `leg_swap` pins it by SHA per round (as with
the alias payload), and the manifest records the reuse.

## 4. Failure modes (mandatory table)

What the build changes vs T-437: the payload's table writes move
from `L1[idx]` (live) to `L1[0x200]` (alias); the data write's
destination VA moves from the live VA to the alias VA; the
clear's read-back target moves from the restored live word to the
alias zero; the PoC MVA moves to the alias VA. **Preserved:**
the live entry and its read path/readers; the verify leg (bytes);
the first stage and the header (no APP/flash byte changes at all —
this is an H12 payload rebuild, H13 never called); the record
semantics; the slice arithmetic and round order. **Could a
mistake stop the APP before USB/PTP comes up? No** (payloads run
only inside the armed 0x1008 hook after boot; no APP-slice byte
changes; the RAM-only alias never persists; H13 does not cover an
APP that loads and crashes — this class is not entered).

| Failure | Behaviour in this build | Recovery |
|---|---|---|
| Alias slot non-zero at pre-arm (pre-arm read or in-payload gate) | **E1 (payload) / PREARM_REFUSE (driver): zero table writes**, abort, no swap round armed | Re-scan/abort; power cycle not needed |
| Live slot not stock at pre-arm / invariant | PREARM_REFUSE / SWAP_LIVE_SLOT_FAIL; abort | Power cycle (RAM descriptor rebuilt from flash) |
| Pre-write gate fail (magic/total/off+len/low-12/live-stock) | **E1, no L1 write, no span write** | None needed; abort |
| Alias clear fails (read-back ≠ 0) | **F1, loud abort** (payload reports 0xF1 only after the clear STR was attempted; driver aborts, swap never reported OK) | Power cycle (RAM-only) |
| Alias write dropped / wrong alias word | Slice round still clears alias + reports 1 (honest limit carried from T-437: no in-payload memcmp); **VERIFY refuses F0**; driver aborts | Power cycle; RAM span discarded |
| Record tampered between slice and verify | **VERIFY F0, no write, live/alias slots untouched** | Abort; re-prime |
| Verify memcmp mismatch (span corrupted/evicted) | **VERIFY F0, no write** | Abort (window-missed grade); power cycle |
| Death inside an alias round (fault in the masked window → the pinned fatal spin, T-414) | Alias section may be installed; span torn; **the live entry untouched throughout** | Power cycle / battery pull. **H13 is not needed and not called on** (RAM only) |
| Death between rounds | Alias is always cleared before status 1 — no inter-round table state at all (stronger than T-437's S6a: not even the alias persists) | Power cycle (optional) |
| Wrong alias slot/word (base mutant) | Emulation: writes dropped → VERIFY F0; platform-correct outcome is a refuse/abort, never a silent OK | Power cycle |
| Wrong PA / kernel span / straddle (driver side) | `check_pa_window` refuses before any round is armed (mutants gated: straddle-PA, kernel-PA, out-window) | None needed |
| CPU1 stale read (P2 pending, T439-3) | Driver proceeds on the model GO; a stale CPU1 read refuses at the host VERIFY/REREAD (benign F6), never a wedge by itself | Power cycle; abort the swap |

Every row is RAM-only; a power cycle rebuilds the L1 table from
flash (T-430 §3.4); **the recovery stays a model claim** (pending
hardware proof, per the lead's E7 disposition).

## 5. Evidence (gates, counts, mutants)

```sh
.venv/bin/python3 scripts/patches/t440_swap_build.py   # alias 464B e3089259… / verify reused 316B 1b6877c5…
.venv/bin/python3 scripts/patches/t440_gates.py        # 117 PASS, 0 FAIL (deterministic)
.venv/bin/python3 scripts/patches/t440_session_driver.py --simulate   # 20 pass, 0 fail
.venv/bin/python3 scripts/patches/t440_fake.py         # SWAP_OK — self-check PASS
```

- **G0 (historical control):** the L-based flip of the T-437
  census — `raw_mcr` keyed on `(opc1, L, CRn, CRm, opc2)` tuples —
  **FAILS both frozen payloads** (`ICIALLUIS` present, zero ISB,
  `TLBIMVA not followed by DSB,ISB`) and **PASSES** the alias
  payload (`DCCIMVAC, DSB, ISB, DCCMVAU, DSB, TLBIMVA, DSB, ISB`
  static order), the reused verify (zero MCR), and C′-comparison
  shapes. The frozen bytes are hash-pinned in the gate
  (`60abdfb6…`/`66147bc2…`), so the control runs on the ships' bytes.
- **G0b (requirement-3 decode layer):** every `STR/STRB` in the
  alias image is classified via capstone + dataflow: 9 OUT-window
  stores (`[ip, #imm]`), 2 alias-slot stores (`str r1,[r3]` at
  `0x0dc` install and `0x150` clear, each fed by the `0x3F004800`
  literal load), 1 alias-VA `strb` (`lr,[r1],#1`). **No STR with an
  `[r2]` base** (the live-slot register is read-only); no other
  table store exists. The alias store operands verify against the
  pool words.
- **G3 (emulation, R40 + R60):** per copy (R40 PA `0x7CE00000`,
  R60 PA `0x7F60033E`): A1/A2 status 1 with **alias slot 0 AND live
  slot stock after every invocation**, slice bytes == PEM slices,
  record == stock; dynamic MCR traces exactly `[DCCMVAU,DSB,
  TLBIMVA,DSB,ISB, DCCIMVAC×k, DSB,ISB, DCCMVAU,DSB,TLBIMVA,DSB,
  ISB]` (k = 6/3 for R40 A1/A2 and 7/3 for R60 A1/A2), with
  **TLBIMVA operands all `0x20000000` and DCCMVAU operands all
  `0x3F004800`**; PoC operands the exact alias-VA line list;
  **stores never touch any live Linux-window slot** (both copies'
  slots checked) and the alias slot's 4 bytes are the only
  table-range stores; VERIFY zero-MCR, no L1/slot/span stores,
  full span == PEM; r4–r11 untouched; tails `0x4005B8C4`.
  Failure cases: alias-nonzero → E1 (zero table stores);
  live-slot-mismatch → E1; tampered record → VERIFY F0; corrupt
  span → F0; dropped alias writes → VERIFY F0; corrupt clear →
  **F1 with the clear STR before the status store** (restore-first);
  double-entry no-op (sentinel kept). Mutants that bite (address/
  base, per the standing gate): alias-slot-literal+4 → VERIFY F0;
  AS-mov at the write-setup site → VERIFY F0; L1-base+4 → ≠1;
  OUT-base+4 → ≠1; magic+1 → E1; counter-guard+1 → ≠1; tail+4 →
  wrong final pc; alias-OR-word+1 → VERIFY F0; REQ PA+1 → E1;
  REQ stock+1 → E1; REQ src+1 → VERIFY F0; REQ slice-len+1
  (off+len>451) → E1. Every compared ADDRESS/BASE mutant bites.
- **G4 (driver):** fail-closed; new go string pinned; alias
  constants; slice arithmetic 336+115=451; 6 alias legs;
  `simulate()` 20/20 (including the compensating refusals for the
  dropped payload checks: straddle-PA and zero-len).
- **G5 (manifest):** hashes/sizes match the files; frozen hashes
  recorded as superseded; payload bytes git-ignored.
- **Fake-link (t440_fake.py):** `leg_swap` through the real
  `run_round` transport (warm/gadget/payload pops, pre-arm read
  rounds incl. the alias-zero read, per-round live-slot invariant
  read rounds, hook restore-and-verify every round) on the fake
  RAM world: **SWAP_OK, 6/6 rounds OK, both spans == owner PEM,
  live slots stock, alias slot zero after every copy.**

## 6. Gates' honest limits (what emulation does not prove)

- MCRs are host-side traces (no cache/TLB hardware effect modeled);
  MRS/MSR are no-ops (CPSR correctness rests on the static audit);
  the alias-write translation model (descriptor-aware store
  landing in the T-437 pattern) proves *control-flow and
  descriptor* behaviour, **never** that silicon executes the alias
  VAs correctly — R-4a (validation V6) is INCONCLUSIVE and
  necessarily live-only. The `AS-mov` mutation result (above)
  demonstrates the gate is sensitive to the write-setup operand,
  not that hardware uses it.
- CPU1 visibility (T439-3) remains **FAIL as a visibility proof /
  PENDING P2** — the go/no-go (reused unchanged) is a model GO; the
  alias inherits the gap (same PA/line/PoC would be covered by P2
  *if* it ever ran).
- The `L1[0x200]` slot on the *sitting's* boot is checked only by
  the new pre-arm read (requirement 1) — this build adds it; nothing
  else in the record shows it per-boot.

## 7. What the validator should look at hardest

1. **The decode-level STR census's completeness:** the classification
   covers every `STR/STRB` spelling present; a newly-accepted
   encoding class (e.g., an unclassified store) must fail the gate.
   Grep it against a re-decode of the image.
2. **The emulator's translation model:** `wr8` trusts `rd32(REQ+4)`
   and the slot word read from RAM to attribute alias-permitted
   writes; a mutation that desynchronizes REQ and slot should drop,
   not pass. (Not hardware-proof; V6 stands.)
3. **The driver-invariant rounds' read-vehicle acceptance:** the
   per-round live-slot invariant and pre-arm alias read use
   `desc_for(VA)` + the read vehicle's `live L1[section] == desc`
   check; confirm a corrupted alias word or live word makes those
   reads refuse (they are fail-closed by construction, but the
   descriptor semantics deserve the same mutant treatment as T-437's).
4. **The wrapper's hash pin completeness:** all seven pins are
   checked before the link opens; the alias SHA in `leg_swap` is a
   second, in-driver check. A camera-side change still voids the go.
5. **The budget double-count:** the alias payload is exactly 464 B
   with 8 B spare; the two dropped in-payload checks (straddle,
   len>0) are the *only* deviations, both compensated at the
   driver. Confirm no other T-437 payload gate was lost in the
   reflow (magic/total/off+len/low-12/live-stock all present and
   branching to `refuse_e` before any table write).

## 8. Round-count and wedge-exposure statement

| Count | Value |
|---|---|
| Composed rounds per copy | 2 (pre-arm read rounds) + 3 (A1, A2, VERIFY) + 3 (live-slot invariant read rounds) = **8** |
| Composed rounds per sitting (SWAP leg) | **16** |
| Pops per composed round | 3 (warm-up, gadget, payload) — but a read round's payload pop is the read vehicle, not the alias payload |
| Alias-payload armed pops (the new-risk exposure) | **4** (A1 + A2 × 2 copies) — each installs → writes ≤336 B → PoC-cleans → clears; no round ends installed; each is followed by a live-slot readback |
| Verify armed pops (read-only, reused payload) | 2 (unchanged class) |
| vs T-437 | 6 swap RunRounds (same count) + invariant read rounds net-new (+6 composed rounds) |

Against the unexplained run-5/run-6 wedge class: the owner's
composition (live-sampled parts: C′ unused-slot map/unmap ×9,
run-5 P1's write+PoC through an RW mapping, PIPT coherence) removes
the live entry's RW→RO restore — the one step common to both hangs —
but the **sequence** "unused-slot + live-RAM + RW + data write +
PoC-by-alias-VA" has **zero live samples** and remains **UNKNOWN as
a sequence** (validation V6, INCONCLUSIVE live-only). If the route
ever wedges live: stop, record the exact round and phase, no re-run
that night; bring option (b) to the owner as its own decision.

## 9. Handoff

The artifact hashes are in §1 (payloads) and the manifest
(`build/payloads/t440-manifest.json`, git-ignored). The chain the
lead owns next: **validation (decoder-verified fresh pass) →
critic → the owner's fresh Tier-3 go on exact pins** (`.brn` guard +
day-of attestation + wedge protocol standing; NO INSTALL under any
outcome). **The wedge cause remains UNKNOWN**; the alias route is
the owner's chosen direction, composed of live-sampled parts,
with R-4a's live-only residual carried openly.

*Offline, build-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record. No Linear/Notion writes; no
firmware bytes changed; nothing executed on any camera; no
`tools/h12/` or driver-of-record edits (the T-437 driver/wrapper/
frozen payloads/display are byte-untouched; the T-440 driver/
wrapper are the new files above).*
