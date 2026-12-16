# T-437 Tier-1 Build Report — the S6a self-contained rebuild (real ISB)

**Task:** T-437 (the payload rebuild under the owner's directives,
Linear XHF-652 @ `93948138` — the owner's three notes).
**Role:** `patch-engineer` (Tier 1: build only, NEVER deployed;
nothing sent to any camera; bytes out of git in `build/payloads/`
only). **Date:** 2026-12-16. **Spec:** the signed-off design
`research/patches/T-430-swap-design-rev2.md` + its T-437 Appendix F
amendment (this pass), the T-436b defect analysis
(`research/disassembly/T-436-wedge-reader-census.md` §8 @ `9a3bcba`),
and the owner's two directives (real ISB `c7,c5,4` everywhere;
S6a self-contained rounds as his default, with the concretely-
stated-why rule if any part is infeasible).

> **What this report is.** The rebuilt payload pair, the gates
> that prove them (including the check that FAILS the frozen
> payloads), the updated session driver + wrapper pins, and the
> design amendment. **Nothing here is represented as live-proven,
> flash-ready or deployable.** The frozen P1/P2 bytes are
> untouched; the new pins MOVE (expected yes, owner note 1).

## 1. The change, stated exactly

| Payload | File (committed) | Output (git-ignored) | Size | SHA-256 |
|---|---|---|---|---|
| Slice (self-contained) | `scripts/patches/t437_slice.s` | `build/payloads/t437_slice.bin` | **468 B** | `0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0` |
| Verify (read-only) | `scripts/patches/t437_verify.s` | `build/payloads/t437_verify.bin` | **316 B** | `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda` |
| Builder | `scripts/patches/t437_swap_build.py` | `build/payloads/t437-manifest.json` | — | `f0494d0ddd21295f4208629848d91f8a4bf1dae39f659c688f8559d68fd5cd85` (source) |
| Gates | `scripts/patches/t437_gates.py` | — | — | `d86815f397a609935818bf07cbc30b4c3ee1e119d9b1c045972012a8a2756b0f` (source, pre-report; re-hash at commit) |
| Driver | `scripts/patches/t437_session_driver.py` | — | — | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` |
| Wrapper | `scripts/patches/t437_live_wrapper.py` | — | — | `aff14dd531aeaca651059c13dc2613be39222f38e1d25b0bb006b35405f34541` |
| Fake-link suite | `tests/t437_fake.py` | — | — | `258baf2f5ea2b15b43ac895f4644acd2c03942fe72f6b85a1f6f750980c4217b` (source, pre-report) |

**Span arithmetic.** Writer-safe code span
`[0x40E4EF10, 0x40E4F0E8)` = 472 B (T-425). Slice payload
**468 B** (4 B spare — one instruction), verify payload **316 B**.
Slice arithmetic per copy: **451 = 336 + 115** — slice 1
`[0,336)` from PLACE `0x40E4E900`, slice 2 `[336,451)` from OUT
spare `0x40E4EB40`; max slice 336 B, source-aligned (no slice
crosses the 336 boundary), **2 slice rounds + 1 verify round per
copy**, order per copy **S1, S2, VERIFY**, copies R40 then R60
(6 swap-phase rounds total). REQ layout (32 B at `0x40E4EAC8`):
`[0]` magic, `[4]` PA, `[8]` expected stock L1, `[12]` 451,
`[16]` slice offset, `[20]` slice length, `[24]` slice source VA,
`[28]` 0 (verify rounds write `[16]=0,[20]=451,[24]=PLACE`;
the verify payload ignores the slice fields).

**Intended behaviour, per invocation (slice payload):** counter
guard → CPSR save/mask → pre-write gates (magic, total 451,
slice len > 0, offset+len ≤ 451, low-12 ∈ {0, 0x33E}, slice
straddle in-section, `L1[slot] == REQ+8` full word; any fail →
**E1, no L1 write**) → record `L1[slot]` at OUT+0x34 → STR
remap `(idx<<20)|0x15406` → **DCCMVAU → DSB → TLBIMVA → DSB →
ISB(c7,c5,4)** (shared `maint` block; the real ISB, zero
ICIALLUIS) → write its slice → PoC-clean that slice's lines
(`DCCIMVAC` loop, lines `[dst&~63, dst+len)`) → **DSB → ISB** →
STR restore the constant stock word `REQ+8` → the same
maint quintet with ISB → verify `L1[slot] == REQ+8` (fail →
**F1**, after the restore STR) → status 1 → CPSR restore →
tail `0x4005B8C4`. **No invocation ends remapped:** status 1
is stored only after the restore + its ISB + the verify.
**Verify payload:** guard → CPSR → E1 pre-checks (magic, 451,
low-12, `L1[slot] == stock`) → record check
`OUT+0x34 == REQ+8` (fail → **F0**, no write) → full 451 B
memcmp PLACE-then-OUT-spare (fail → **F0**, no write) → status 1.
Zero MCR, zero L1 stores, zero span stores — it never remaps.

**AAPCS / register discipline (proved, not asserted):** both
payloads touch only r0–r3 + ip + lr (lr = byte scratch / maint
return address set by `adr`; the vehicle returns via the tail
`ldr pc`, never via lr — the proven P2 scratch pattern).
r4–r11 and sp are never written (the gates' emulator records
the register write-set on every clean run and asserts it);
r0/r1 are restored from OUT+0x18/+0x1C and CPSR is restored on
every exit that masked it; the guard-fail exit skips the CPSR
restore it never made. No `BL` anywhere (the proven
no-link-relocation pattern); every branch target is in-image;
the tail `ldr pc, =0x4005B8C4` is present in both.

## 2. The two directives, and the one infeasibility stated concretely

1. **The real ISB (`c7,c5,4`) everywhere.** Both payloads carry
   it after every TLBIMVA (the shared maint quintet, executed
   for both the remap and the restore STR) and after the PoC
   clean (`DCCIMVAC → DSB → ISB`). The frozen defect is
   corrected in the bytes: the new census ( §4, G0/G1) names
   every system op by raw tuple and **fails the frozen P1/P2**
   (`ICIALLUIS (0,7,1,0)` present, zero ISB) while passing the
   rebuild. The validators' `ISB(7,1,0)` label is corrected to
   ICIALLUIS in the record (T-436b §8.1.3; design Appendix F F-1).
2. **The S6a restructure (his default).** Implemented as above:
   self-contained rounds, 2 slices + 1 read-only verify per
   copy, no inter-phase live-remap state exists to retire.
   **The one infeasible part, stated concretely (not silently
   fallen back): a per-slice in-payload memcmp does not fit.**
   Measured: memcmp setup + loop + F0-status plumbing costs
   +48 B over the slice payload's budget (468 B used, 4 B spare
   of the 472 B ceiling) — fitting it would require dropping
   ~44 B of load-bearing gates (low-12, straddle, slice-bounds
   or the L1 full-word check), which this rebuild refuses to
   do. Per the owner's own alternative ("the memcmp per slice,
   **or** the full-span memcmp as its own read-only round"),
   the memcmp therefore lives in the separate read-only verify
   round (316 B, zero MCR). Consequence, stated honestly: a
   slice round's status 1 means "slice written, cleaned,
   descriptor restored + verified" — **content proof is the
   verify round's job**, and the driver never reports a swap
   OK unless every verify returns 1. A dropped slice write is
   caught there (gated: drops → VERIFY F0, §4 G3), with the
   descriptor already stock. No fallback to the inter-round
   live-remap state was taken or needed.

## 3. Failure modes (every modification claim names them)

What the patches must preserve: callee-saved r4–r11 + sp (proved
by the write-set gate); the hook args r0/r1 (saved/restored);
CPSR (saved/restored on every masked exit); the descriptor
invariant (every round ends `L1[slot] == stock`, gated after
every invocation in emulation); the record word (written by
slice rounds, checked by verify rounds); the 451 B spans'
neighbours (writes are exactly the slice bytes, gated by the
store trace: span stores == slice length, no other Linux-window
stores); the writer-safe spans and the COLDDATA exclusion
(driver transport unchanged, exact-length + readback).

| Failure | Behaviour in the rebuild | Recovery |
|---|---|---|
| Pre-write gate fail (magic/len/slice/low-12/straddle/L1) | **E1, no L1 write, no span write** | None needed; abort, re-scan |
| Restore-verify mismatch (restore store did not land) | **F1, after the restore STR was attempted** (restore-first by trace order, gated) | Power cycle (RAM descriptor rebuilt from flash) |
| Slice write dropped / torn (remap word wrong, store fault analogue) | Slice round still restores + reports 1 (honest limit, §2); **verify round refuses F0**; driver aborts, swap never reported OK | Power cycle; RAM span is discarded |
| Record tampered between slice and verify | **Verify F0, no write, descriptor stock** (the record check exists for exactly this gap) | Abort; re-prime |
| Verify memcmp mismatch (span corrupted / evicted + refilled) | **Verify F0, no write, descriptor stock** | Abort (window-missed grade); power cycle |
| Death inside a slice round (fault in the masked window → the pinned fatal spin, T-414) | S1/S2-shaped: section may be RW, span torn — **RAM only** | Power cycle / battery pull; L1 rebuilt from flash, stock key refilled from NAND. **H13 is not needed and not called on.** |
| Death between rounds | No state to die in: the descriptor is stock between every pair of rounds (the acceptance gate) | Power cycle (optional) |
| Wrong PA / kernel span / straddle (driver side) | `check_pa_window` refuses before any round is armed (mutants gated) | None needed |

**Could a mistake stop the APP before USB/PTP comes up?** The
payloads run only inside the armed 0x1008 hook invocation, long
after boot/USB are up; they contain no APP-slice byte changes
(this is an H12 payload rebuild, not an APP patch — no APP
integrity check, backdoor checksum or first-stage sum is
disturbed, because no APP/flash byte changes at all). The
wedge class that remains is the established in-round fault
spin (power-cycle recoverable, RAM-only), unchanged in kind
from the frozen payloads — with the two run-5 candidates
(missing ISB, inter-round live remap) removed by construction.
H13 does not cover a payload fault; the recovery for every
row above is the power cycle, as the design's §3.4 proves.

**Disable without reflashing:** yes, trivially — the payloads
are volatile window bytes placed per round and the hook is
restored per round; not placing them (or power-cycling) is the
disable. Nothing persists in flash by construction.

## 4. Evidence (gates, counts, mutants)

```sh
.venv/bin/python3 scripts/patches/t437_swap_build.py   # slice 468B 0414a294… / verify 316B 1b6877c5…
.venv/bin/python3 scripts/patches/t437_gates.py        # 78 PASS, 0 FAIL (deterministic, two runs byte-identical)
.venv/bin/python3 scripts/patches/t437_session_driver.py --simulate   # 38 pass, 0 fail
.venv/bin/python3 scripts/patches/t437_session_driver.py --self-test  # simulate + payload pins
.venv/bin/python3 tests/t437_fake.py                   # leg_swap PASS (fake-link, real transport)
.venv/bin/python3 scripts/patches/t433_gates.py        # 77 PASS (frozen suites still green, untouched)
```

- **G0 (the fails-the-frozen-payloads check, proven):** the
  decoder-independent census — raw MCR fields
  `(opc1,CRn,Rt,cp,opc2,CRm)` from the word bits, named by a
  raw table `(0,7,11,1)=DCCMVAU, (0,7,10,4)=DSB,
  (0,8,7,1)=TLBIMVA, (0,7,5,4)=ISB, (0,7,1,0)=ICIALLUIS,
  (0,7,14,1)=DCCIMVAC`, cross-checked tuple-for-tuple against
  capstone's independent parse — **FAILS both frozen payloads**
  (`ICIALLUIS present`, `TLBIMVA not followed by DSB,ISB`,
  zero ISB) and **PASSES** the rebuild. The frozen bytes are
  hash-pinned in the gate (`60abdfb6…`/`66147bc2…`), so the
  check runs on exactly the ships' bytes, not a lookalike.
- **G1 (census on the rebuild):** slice static MCR order
  exactly `[DCCIMVAC, DSB, ISB, DCCMVAU, DSB, TLBIMVA, DSB,
  ISB]`; verify zero MCR. No MRC-like word anywhere.
- **G2 (shape):** ≤472 B, word-aligned, writer-safe, branches
  in-span, zero BL, guard-first, CPSR words exactly the
  guard+exit class (2 msr), tails present.
- **G3 (emulation, the gates' own interpreter on the real
  stream, descriptor-aware writes):** per copy (R40 + R60):
  S1/S2 status 1 with the slot **stock after every invocation**
  (the owner's acceptance gate), slice bytes == PEM slices,
  record == stock; **dynamic MCR traces** exactly
  `[DCCMVAU,DSB,TLBIMVA,DSB,ISB, DCCIMVAC×k, DSB,ISB,
  DCCMVAU,DSB,TLBIMVA,DSB,ISB]` (k = 6 for R40-S1, 7 for
  R60-S1 — the slice line counts); verify trace empty, no
  L1/span stores, full span == PEM; r4–r11 + sp untouched;
  tails `0x4005B8C4`. Mutants that bite: tampered record →
  verify F0; corrupt span → F0; not-live (remapped L1) →
  slice E1 with no write; dropped slice writes → verify F0
  (system fail-closed); failed restore → **F1 with the restore
  STR before the status store** (restore-first); double-entry
  no-op (sentinel kept, no stores); patched-binary mutants
  L1-base+4, magic+1, counter+1 (all → status ≠ 1), tail+4
  (final pc wrong), remap-word+1 (→ verify F0 via the
  descriptor-aware store model); REQ mutants PA+1, stock+1,
  src+1, slice-len+1 (E1 / verify F0).
- **G4 (driver):** fail-closed, new go string, slice arithmetic
  336+115=451, 6 swap legs, `simulate()` 38/38 (including the
  new slice-refusal mutants: cross-boundary, zero-len,
  off+len>451, wrong-src, kernel-PA, straddle-PA,
  out-window-PA).
- **G5 (manifest):** hashes/sizes match the files, frozen
  hashes recorded as superseded, payload bytes git-ignored.
- **Fake-link (tests/t437_fake.py):** `leg_swap` through the
  real `run_round` transport (warm/gadget/payload pops,
  pre-arm read rounds, hook restore-and-verify every round)
  on the fake RAM world: **SWAP_OK, 6/6 rounds OK, both spans
  == owner PEM, both slots stock.** The harness's interpreter
  needed the same pc+8 correction the gates carry (an
  `adr`-as-`add pc` decode) — the instrument bug class, fixed
  in both places and named here.

## 5. What the validator should look at hardest

1. **The pc+8 / `adr` decode.** The slice payload's shared
   maintenance is entered via `adr lr, <after>` (capstone
   decodes it as `add lr, pc, #0`). Both interpreters must
   read pc as +8 or the maint return loops. Verify the two
   `adr` encodings against the raw words and the two
   `after_maint` targets (and that `bx lr` is only ever
   reached with lr set by one of those two `adr`s).
2. **The remap word.** Decoded from `MVA | 0x15406` where MVA
   is the section base stored at OUT+0x38 — confirm it equals
   `stock ^ 0x8000` for both indices and that the restore
   writes the constant `REQ+8`, never the record.
3. **The dropped-write honesty.** The slice round has no
   in-payload memcmp by measured necessity (§2); the system's
   content guarantee rests on the verify round + REREAD. Attack
   that chain (e.g. a verify-round bypass in `leg_swap`).
4. **The driver re-scope.** The section-range check now lives
   in `check_pa_window`; confirm no caller path reaches
   `run_round` with an unchecked PA (the `req_override` path
   still calls `make_req_pem`→`check_pa_window` first, and
   `leg_swap` only builds REQs via `make_req_slice`/
   `make_req_verify`).
5. **The census field layout.** The raw decoder's field
   offsets were validated against capstone for all six ops;
   re-derive them independently — a wrong offset that still
   agrees with itself twice would pass G1 without proving
   anything (the T-334 lesson).

## 6. Handoff

The artifact hashes are in §1 (payloads) and the manifest
(`build/payloads/t437-manifest.json`, git-ignored). The chain
the lead owns next: **validation (decoder-verified fresh pass)
→ critic → decision packages to the owner** (new pins + the
S6a restructure's confirmation). The wedge cause remains
**UNKNOWN** (ISB the named candidate, the inter-round state
the co-candidate — both removed by this rebuild, neither
proven as the cause). The owner's gate stands: no sixth
sitting on these bytes without that chain.

*Offline, build-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record. No Linear/Notion
writes; no firmware bytes changed; nothing executed on any
camera; no `tools/h12/` or driver-of-record edits (the T-433
driver/wrapper and frozen payloads are byte-untouched; the
T-437 driver/wrapper are the new files above).*
