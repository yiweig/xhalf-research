# T-354 — sink-logger redesign on the owner's post-wedge constraints (XHF-588)

**Status: ARTIFACTS ONLY — no camera, no live work.** Implements the T-353
integration (most likely cause PROVISIONAL: install completes → hot sink
#9/#10 fires in USB mode → unbounded LDREX/STREX claim loop never
terminates; H-b refuted; #11/#8 refuted-hot; #0–#7/#12/#13 CONFIRMED-scoped
cold). The sealed T-350/T-351/T-353 artifacts are history; this is a NEW
package (new SHAs) superseding the wedged one.

**Report:** `research/patches/T-354-sink-logger-redesign.md` (this file).
**Builders:** `scripts/patches/t354_build.py`, `t354_handler.s`, `t354_install.s`.
**Gates:** `scripts/patches/t354_gates.py` — **143 checks, 0 failures**.
**Driver:** `scripts/disassembly/t354_sink_logger_session.py`
(SHA-256 `932d28cf…`) with per-stage go strings
`OWNER-GO-T354-STAGE1/2/3` (self-test 9/9, dry-run clean, wrong-go refusal
verified rc 2). **Artifacts (git-ignored `build/payloads/`):**

| Artifact | Size | SHA-256 |
|---|---|---|
| `t354_trampoline_placement.bin` (10 stubs + handler, single span) | 336 B | `69d9ea0e…` |
| `t354_buffer_prestate.bin` (header + sentinel records) | 304 B | `ae7e0344…` |
| `t354_install_stage1.bin` (verify-only + report) | 420 B | `8bc80235…` |
| `t354_install_stage2.bin` (one sink #0) | 376 B | `d9dab854…` |
| `t354_install_stage3.bin` (full 10) | 376 B | `869d0e8c…` |

Manifest `build/payloads/t354_manifest.json` (SHA `f25d4761…`) pins all of
the above; builders fail closed on slice/tool pins and are deterministic
(gates rebuild asserts it).

## 1. Design changes vs the wedged package

**Bounded claim (constraint 1).** No LDREX/STREX anywhere (gates static
scan: zero such words in any artifact). The handler claims with a short
interrupt-masked section: `mrs/push/cpsid` → `ldr count; cmp #12;
bhs full; add; str count` → `pop/msr` (unmask). **Masked window =
9 instructions** (gates counts cpsid→msr span), claim proper = 5.
**Instruction-level boundedness proof:** the handler contains **zero
backward branches** (gates static scan over the handler code words:
backward=0) and **zero loops** — every branch is forward to
`claim_full`/`done`; the maximum execution length is the handler word
count (44) plus one stub and the displaced word. An unbounded-retry
class is impossible by construction: there is no instruction that can
revisit the claim. Two concurrent CPU0 hits cannot interleave inside
the masked claim (single core, IRQs masked); a CPU1 race on the count
word is unevidenced (T-353a) and even then only overwrites a record —
dest is computed from the checked seq, so no out-of-bounds store is
possible (concurrent plant gate: count caps at 12, guard region clean).

**Drop/keep (constraint 2).** Kept #0 `0x4043B580`, #1 `0x40508FB0`,
#2 `0x405621D4`, #3 `0x404341C4`, #4 `0x404336D0`, #5 `0x40433E98`,
#6 `0x40433EE4`, #7 `0x4043BA24`, #12 `0x402294D4` (→ new ID 8),
#13 `0x404323A4` (→ new ID 9). Dropped #8–#11 (hot #9/#10 per T-353b;
#11 generic + #8 in the owner's drop class). **Hot-sink gate:** the
gates script reuses the analyst's `t353b_census.py` `_closure2` +
`USB_ENTRIES` machinery over the NEW 10-sink set — **zero hot** in the
240-function USB-mode closure (T-353b §3.2 table: kept sinks all "no").

**Argument dereference (constraint 3).** The generic sink is gone, so
the handler has **no argument-dereference filter at all**. Its only
dereferences are fixed-VA (count word, slot via `0x40E0F51C`,
null-checked before `ldrh` — slot-null gate PASS). Arg regs are logged
by value from the stack, never dereferenced. Re-verified by emulation
with garbage sentinels in r0–r3 on every sink run.

**Stack statement.** Redesigned handler frame = **28 B**
(`push {r0-r3,ip,lr}` 24 B + CPSR save 4 B); stub adds 0; sink frames
are stock. Total added stack vs stock ≈ 28 B (T-353a's ~330 B figure
included the stock sink frame; the *added* part is 28 B). Assumption
(unchanged, stated): calling tasks have ≥28 B spare beyond their stock
frame — task stack sizes remain UNKNOWN from held evidence.

**Spans.** Handler (176 B incl. pool) + 10 stubs (160 B) = 336 B fit the
single 432 B placement span — **no handler split, no cross-chunk
patching** (the T-351 split's risk class is eliminated by dropping the
filter). Buffer (304 B) alone in the output span at `BUF=0x40E4EB00`.
Layout-B holds each stage's install image (≤420 B).

## 2. Staged payloads (one template, three builds)

All three share the T-350 install shape (counter guard, CPSR mask,
10-sink verify loop vs stub displaced copies, hook restore index-0,
status, CPSR restore, tail-call). They differ only in patch count and
stage-1 report mode:
- **Stage 1 (verify-only, patch 0):** verify loop + report loop (re-reads
  the 10 sink words into the 10 buffer records' W0), patches nothing,
  restores hook, status=1. Reply must arrive — a wedge here implicates
  the install path itself.
- **Stage 2 (patch 1):** verify all 10, patch sink #0 only, publish its
  line, restore hook, status=1. Driver adds a responsiveness probe
  (one ordinary unarmed `0x1008` must reply `0x2001`).
- **Stage 3 (patch 10):** verify + patch all 10, then the T-351 arc
  (checkpoint → fifo arc → buffer readback → classify).
Emulation per stage (gates): stage 1 patches 0 + report words == stock
first words 10/10; stage 2 exactly 1; stage 3 exactly 10; refusal on
corrupt sink patches nothing.

## 3. Gates — ALL PASS (143 checks)

Dual decode (clang vs capstone) · stub/patch consistency 10×5 ·
write-set static + emulation · S4 patched-vs-stock per sink (regs
identical, record fields exact) · **bounded proof** (0 LDREX/STREX,
0 backward branches, masked window 9) · hot-sink zero (T-353b machinery
re-run) · filter re-verified (no argument dereference exists; slot
null-checked) · staged emulation 1/2/3 + refusal · cache publish per
patched line + ICIALLU (MCR-recorded) · restore byte-compare ·
sentinel · buffer-full 10/10 + concurrent plant (caps at 12, guard
clean) · mutants bite: cap `12→13` ⇒ OOB guard, slot base ⇒ wrong
halves, install table base ⇒ refuse.

## 4. Failure modes (short form)

RAM-only trampolines/payloads; power cycle (battery pull if hung)
returns to stock; H13 neither needed nor applicable; no flash measure
exists to undo. A wedge at any stage stops the sequence (each stage
needs its own go; the driver refuses stage N+1 without it).

## 5. Handoff

- **Per-stage go strings:** `OWNER-GO-T354-STAGE1/2/3`.
- **Payload SHAs:** §header table (full SHAs in `t354_manifest.json`).
- **Bounded-claim proof:** §1 (masked 9-instruction window, zero
  backward branches, zero exclusives — gates static scan).
- **Drop/keep justification:** T-353b §3.2/§4 (kept sinks cold;
  dropped #9/#10 hot).
- **Validator should re-derive first:** (1) the masked-claim instruction
  span and the zero-backward-branch scan; (2) the T-353b closure re-run
  against the new set (gates import the analyst's census module);
  (3) the post-unmask stack offsets in the new handler (frame shifted
  by the CPSR push — emulation caught an off-by-4 here and the gates
  now pin the record fields per sink).
- **Single best next check:** re-run `.venv/bin/python3
  scripts/patches/t354_gates.py` (rebuilds, asserts determinism,
  re-runs all 143 gates including the boundedness proof and hot-sink
  census reuse).

*No live work was performed. The lead owns the staged plan and Linear
integration; nothing here is promoted.*
