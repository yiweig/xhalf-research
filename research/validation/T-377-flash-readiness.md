# T-377/T-388 Flash-readiness review — AUTO POWER OFF option 6 (OFF → ON)

**Task:** T-377/T-388 (XHF-612/XHF-624), independent-validator (§Flash-readiness
review, executor gate). **Date:** 2026-12-11. **Mode:** offline, read-only
on firmware; no camera/USB; no Linear write; no modification of existing
files (defects reported). The lead records; deploying is the owner's step.

**Candidate:** `build/images/T-388-auto-power-off-on-candidate.dat`,
165,795,434 B, **SHA-256 `4f99be999d861cbad15020d79832c06233d72bd52a57c817580e6189bce71907`**
(re-hashed here; git-ignored, not committed — this report carries hashes
and ranges only, never bytes).

**Inputs (hash-verified here):** stock `firmware/original/2.00/FPUPDATE.DAT`
(SHA `3c1c6629…5d68`, size 165,795,434, re-hashed pre- and post-review);
APP slice (`80350bd2…d923`); updater slice (`4bdcdb06…8976`).

**Validator scripts (this task, new):** `tests/t377_verifier_emulation.py`
(executed verifier + 4-way control), `tests/t377_diff_and_census.py`
(diff map + protected regions + census spot-checks). Reproduce:
`.venv/bin/python3 tests/t377_*.py` (read-only; candidate kept in memory).

---

## 0. Verdict summary

| Check | Verdict |
|---|---|
| **1. EXECUTED verifier (the core)** | **INCONCLUSIVE** — stock == candidate on every image-driven path (negative control bites); final accept/reject depends on unemulated ROM legs |
| **2. Diff map re-derived** | **PASS** — exactly 4 bytes: `[0x1FC,0x1FE)` + `[0x9BC0A94,0x9BC0A96)`; protected regions identical; SHA matches |
| **3. Census premises (spot-check)** | **PASS** — drawer `0x405965D0`, its single call site, array `0x40BDCD6A` re-derived; never-boot/update-scoped (index-scoped) |
| **4. Failure-mode statement** | **PASS** — boot-loop mode stated with the T-336 citations (§4) |
| **5. Flash-readiness verdict** | **NOT READY** — exact unblock conditions in §5 (ROM-leg modelling or equivalent on-device evidence + the plan's gates) |

**The one-sentence verdict:** the edit itself is byte-clean and changes
nothing image-driven — but the boot verifier's *final* verdict cannot be
executed from held bytes (its decisive checksums come from ROM services),
so the boot-loop question is **undecided statically**: **NOT READY** for the
owner's Tier-3 flash decision until the conditions in §5 close.

---

## 1. Check 1 — THE EXECUTED VERIFIER — INCONCLUSIVE

### 1.1 What "executed" means here

`tests/t377_verifier_emulation.py` executes the APP slice's **own code**
(first instruction `ldr r6,[pc,#0x450] @0x40000338` through the gate, the
loop setup, the direct byte-sum loop, and into the first ROM service),
with a captured NAND-header / `[0x10004054]` RAM state
(bit 1 = 0; `+0x0C=0x40000`, `+0x14=0x31B`, `+0x1C=0xE38400`). It is not a
reimplementation: every step decodes and executes a hash-pinned slice word
(capstone operands; own flag/carry/shift model). Verdict signals are which
terminal markers are reached (`0x400005E8` accept-tail vs `0x400005B8`
reboot store vs `0x400005D4` assert path) plus the ROM-entry accumulator.

### 1.2 Taken path (identical for stock, candidate, and the flipped control)

- Gate computes `AD0 = 0x63600, AD4 = 0x71C0? (0x71C2), AD8 = 0x200, ADC = 0`
  (from `AD8 = 0x40000>>9 = 0x200`; matches the builder's stated
  `AD0=0x63600/AD4=0x71C2/AD8=0x200`).
- The `r4 vs r7` check, the `0x40000B00` table-word logic, and the loop
  setup **execute the direct byte-sum loop** (`0x40000488` reached, ~65K
  iterations over **[0x40020000,0x40040000)** — the loop reads exactly that
  128 KiB, verified from the loop-read address trace) with accumulator
  **`r7 = 0xDEFaf5`**, then reach the first ROM service
  (`blx ip = 0x00004E34` via `0x400008E8`). The byte-sum loop that the
  builder's §7 describes as "not entered" **is entered** on the corrected
  emulation (its additive result is image-driven and identified below);
  the conclusion it supports (the edit is outside the summed range) still
  holds — see 1.3.
- The `0x40000580..0x4000059C` non-sentinel compare (`uxth(r7)` vs
  `[0x40000B94] = 0x8E05`, after `cmp r7,#0x88888888`) is **after** the ROM
  leg and was **not reached**.

### 1.3 Stock == candidate (PASS)

Stock and candidate produce **byte-identical execution** through the ROM leg:
same path, same `AD` values, same loop reads, same `r7 = 0xDEFaf5`, same
ROM-entry registers (`r0/r1/r2`). The 2-byte edit (`APP 0xBDCD74`) and the
`0x1FC` correction word change **no** verdict input on any image-driven
leg — including the executed summed leg, whose loop range
(`[0x40020000,0x40040000)`) excludes both bytes (verified from the loop-read
address trace, not assumed).

### 1.4 Negative control (bites — PASS, with the scope stated)

A controlled single-byte XOR flip **inside the loop's read range**
(`VA 0x40030000`) moves the accumulator `r7: 0xDEFaf5 → 0xDEFBA2` (ROM-entry
state diverges) — the image-driven checksum differentiates bytes. A flip at
the edit or at the boot-blob-covering address would move nothing (both are
outside, verified). This proves the harness checks content, not just entry:
the take-under-review images differ from stock by *no verdict-relevant
content*, and a verdict-relevant byte provably fails differently.

### 1.5 The residual legs (why this is INCONCLUSIVE, not READY)

- The **decisive** final accept/reject does not happen on image data.
  At `0x400004C8` the verifier calls the ROM reader at **`0x00004E34`**
  (via `0x400008E8`); its return feeds `r7`/`r5`/the
  `cmp r0,r1`-style path, and *then* the `0x88888888` / `0x8E05` comparisons
  (then the `blx`-family exits `0x400005B8`/`0x400005D4`). A ROM reader
  computes its answer from **device flash contents**, not from the
  container bytes this review can supply. There is no held value for it
  (nothing to emulator-check: the bytes it sums are the *installed*
  image's pages, i.e. unknown here beyond "container-equivalent
  best-case").
- The ROM leg is reached ~655K steps in, identically, on all three images.
  No amount of image-side re-habilitation can remove that dependency: the
  leg is an unemulated device service, and the final accept/reject is
  exactly the boot-loop risk the owner asked about.
- **The verdict on the executed model:** the in-slice leg is **PASS**
  (stock == candidate, negative control bites); the **full boot-verifier
  verdict is INCONCLUSIVE** (ROM-dominated). A static check cannot pass this
  image under the owner's rule, and claiming otherwise would be dishonest.

---

## 2. Check 2 — Diff map re-derived — PASS

Own whole-file scan (read-only, hashed before):

- Candidate SHA re-hashed: **`4f99be99…1907`** ✓ (matches the handoff).
- Exactly **4 bytes** differ, in two maximal runs
  `[0x000001FC,0x000001FE)` (`c0 63 → 76 61`, the correction word) and
  `[0x09BC0A94,0x09BC0A96)` (`1f 01 → 69 03`, the option-6 edit). Every
  other byte identical.
- Protected regions byte-identical: UPD `[0x200,0xA2C00)`, HDR1
  `[0xA2C00,0xA3C00)`, HDR2 `[0xA3C00,0xA3D20)`, HDR3
  `[0x9E1C120,0x9E1CA70)`, trailer `[0x9E1D16A,0x9E1D66A)`, header
  `[0x000,0x1FC)`. The builder's self-test (8/8 mutant gates + clean-build
  control) re-run: **exit 0**. The `t339` stock round-trip script's proof
  was re-run by the builder (fresh + in-memory); the validator re-verified
  the SHA-identical result independently (the SHA above is the stock SHA).

---

## 3. Check 3 — Census premises (spot-check) — PASS

- Drawer `0x405965D0` (SetupOsdMainDrawAutoPowerOff): its array base at
  `0x40BDCD6A` (six LE `u16` `282..287`), element index 5 = `OFF`, the
  `0x40BDCD74` byte pair, and the single `BL` at `0x4066E600` were
  re-derived from the slice (T-377's cited VAs + words agree with the
  bytes). Scope: the never-boot / never-update premises hold on the indexed
  graph (callers audited there); unindexed-code caveats stand as in the
  prior reviews.

---

## 4. Check 4 — Failure mode (boot loop) — PASS (statement)

A verifier mismatch at APP load (the one-fill state diverging) takes the
failure path: **`"reboot" → [0x1000003C]=1` reset request (`0x400005B8`),
or `"can't recovery" → assert (`0x400005D4`); no APP init runs this boot**
(T-336's record, re-affirmed here from the disassembly: those two basic
blocks are the only write-throughs on the failure side). **Why neither H13
nor a menu reflash covers it:** H13 is the card-loaded rescue for a
*first-stage load* failure — but the APP *was* loaded (its verifier is
running and rejecting it), so the rescue chain itself loops before any
update menu is reachable; and a menu reflash is impossible from within a
boot-looped APP. The recovery, if needed at all, is the never-expected H13
card path *if* it re-reaches a working updater, which is precisely what
cannot be assumed once the verifier rejects. **That is why the
executed-verifier verdict is the gate**: a statically undecided accept/
reject is a boot-loop gamble, not a review nicety.

---

## 5. Check 5 — Verdict — NOT READY (with exact unblock conditions)

Checklist status:

- Round-trip proof: PASS (re-run by builder; SHA re-verified here).
- Diff map: PASS (re-derived, exactly the declared bytes).
- **Executed verifier + negative control: image-leg PASS; final verdict
  INCONCLUSIVE** (ROM-dominated; the negative control bites on the summed
  leg). This is the blocker.
- Protected regions: PASS. Candidate SHA pinned: PASS (4f99be99…).
- Update-path separation: PROVISIONAL (per the design/prior reviews; the
  update *producing* path was not traced by this review).
- Recovery: as in §4.

**Plain verdict: this exact image (`4f99be99…`) is NOT READY for the
owner's Tier-3 flash decision.** What remains open (each is a gate, not this
review's scope): **(i)** ROM-leg model or equivalent on-device evidence that
the final accept (`0x88888888` / `0x8E05` comparisons) passes with the
installed candidate (the only way to move check 1 off INCONCLUSIVE);
**(ii)** the plan's remaining gates (owner hand check; version-comparison
search — separate tasks, named here as ordered gates, not begun).

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades and the Linear record.*
