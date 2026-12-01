# T-241 — The merged-gadget round (two pops) — design, byte re-derivation and caveat

**Status:** static + offline only. **No device was opened, no USB operation was performed,
and the live merged round is NOT authorised by this task.** The variant is encoded, stub-proven
and gated behind the unchanged owner-gate flag.

| Item | Value |
|---|---|
| Task | T-241 (Linear `XHF-416`), menu item 2a |
| Base commit | `f16d21b` (T-240 reseat-resilient `--run`), tree clean before this task |
| Inputs | `tools/h12/sidc-payload.py`, `tests/t240-reseat-resilience.py`, `research/disassembly/T-236-payload-round.md` §4.3, `research/validation/T-238.md` claim 4, runbook §27 (`a69beed`) |
| Deliverables | patched `tools/h12/sidc-payload.py`; `tests/t241-merged-round.py`; this report |
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Mapping | `VA = 0x40000000 + file_offset`, **PROVISIONAL** (`scripts/analysis/xhalf.py`); the physical load address is UNKNOWN and is not needed for this task |
| Default-plan identity | unchanged: `--plan` `649ba660…300`, `--check-image` `a375d2e7…0157` |
| Merged-plan identity | `b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a` |

---

## 1. Scope and what is new

The 2026-11-30 payload round (runbook §27) proved the three-pop recipe end to end:
pop under `0x40002618` (DCCISW) → pop under `0x40002720` (ICIALLU) → pop under the host shim
`0x40E4E900`, with the counter moving `0x5A5A0000 → 0x5A5A0001` and the free-list walk
consistent (`n = 1`).

The firmware also contains a routine at **`0x40002740`** that performs *both* cache operations in
one invocation: `DCCSW` (clean L1 D by set/way) followed by a tail branch into the
`ICIALLU + DSB + ISB` gadget. Using it would make the round **two pops instead of three** and
remove the reseat between the cache stage and the payload stage.

This task (a) re-derived that contract from the bytes independently, (b) added a selectable
merged plan to the reseat-resilient tool, (c) stub-proved it, and (d) states its distinct
qualitative risk: **`0x40002740` is referenced nowhere in the image — invoking it would be its
first-ever call.**

What this task does **not** do: it does not establish that the merged recipe works on the device,
that the DCCSW form is sufficient, or that unreferenced resident code is safe to invoke. Those
are exactly what the (still gated) live round would test.

---

## 2. Byte-level re-derivation of the merged contract

Everything below was re-derived from the hash-verified slice during this task, independently of
the text in T-236 §4.3 and T-238 claim 4; both are cited where they agree.

### 2.1 Instruction words (A32, little-endian)

```
VA          file off    word        decode
40002740    0x2740      E1A0300E    mov  r3, lr
40002744    0x2744      EBFFFFC5    bl   0x40002660          ; DCCSW-by-set/way loop
40002748    0x2748      E1A0E003    mov  lr, r3             ; restore the caller's lr
4000274C    0x274C      EAFFFFF3    b    0x40002720          ; ICIALLU + DSB + ISB
```

`[0x40002740, 0x40002750)` — 16 B, four words, end-exclusive.

Branch arithmetic (own recomputation, `target = PC + 8 + (imm24 << 2)` with PC = the
instruction address):

* `0x40002744`: `imm24 = 0xFFFFC5` = −59 → `0x4000274C − 236 = 0x40002660` ✔
* `0x4000274C`: `imm24 = 0xFFFFF3` = −13 → `0x40002754 − 52 = 0x40002720` ✔ (a plain `B`, no
  link register write, so the callee's `bx lr` returns to the **caller's** `lr` restored at
  `0x40002748`)

### 2.2 Callee 1 — the DCCSW loop `0x40002660`

```
40002660  E3A00000  mov  r0, #0
40002664  EE070F5A  mcr  p15, 0, r0, c7, c10, 2   ; DCCSW (clean L1 D by set/way)
40002668  E2900101  adds r0, r0, #0x40000000      ; next way (bits 31:30)
4000266C  3AFFFFFC  blo  0x40002664               ; carry clear -> next way
40002670  E2800040  add  r0, r0, #0x40            ; next 64-B line (set, bits 12:6)
40002674  E3100A02  tst  r0, #0x2000              ; bit 13 set after 128 sets
40002678  0AFFFFF9  beq  0x40002664
4000267C  F57FF04F  dsb  sy
40002680  E12FFF1E  bx   lr
```

Own MCR field decode of `EE070F5A` (`coproc=15, opc1=0, Rt=0, CRn=7, CRm=10, opc2=2`) →
**`p15,0,r0,c7,c10,2` = DCCSW**. For comparison the validated gadget's word
`0x4000261C EE070F5E` decodes to `c7,c14,2` = **DCCISW** (clean *and invalidate*), and
`0x40002720 EE070F15` → `c7,c5,0` = **ICIALLU**. The three MCR fields were decoded from the
word bits, not copied from the prior report's table.

Own hand-trace of the loop: `r0 = 0` → MCR → `adds` gives `0x40000000` with C=0 → `blo`; four
ways per set (`0x0, 0x40000000, 0x80000000, 0xC0000000`, the fourth `adds` setting C=1) → then
`add #0x40`, 128 sets (`r0` reaching `0x2000`) → `tst` exits. **512 MCRs, final `r0 = 0x2000`.**
Geometry: 4 ways × 128 sets × 64 B = **32 KB**, the Cortex-A7 L1 D default assumed by T-236 §4.1
/ T-238 §6(f). Negative control from that report stands: a `0x4000` stop mask would not give
`0x2000`.

### 2.3 Callee 2 — the I-gadget `0x40002720`

```
40002720  EE070F15  mcr p15,0,r0,c7,c5,0   ; ICIALLU
40002724  F57FF04F  dsb sy
40002728  F57FF06F  isb sy
4000272C  E12FFF1E  bx  lr
```

It reads `r0` as the (ignored) MCR operand and writes no GPR, so the merged routine's tail
preserves `r0 = 0x2000`.

### 2.4 Contract as a whole

| Property | Evidence | Grade |
|---|---|---|
| Entry is A32-aligned (`0x40002740 mod 4 = 0`) | bytes | CONFIRMED |
| Performs DCCSW-by-set/way then ICIALLU | own MCR field decode + CFG | CONFIRMED |
| Returns `r0 = 0x2000` (positive, **not 1**) | own loop trace; `0x40002720` writes no GPR | CONFIRMED |
| Clobbers `r0`, `r3`, flags; restores `lr`; no stack | word-by-word: `mov r3,lr`, `bl`, `mov lr,r3`, `b`; neither callee has a push/`str sp`/`ldm` | CONFIRMED |
| The return passes FreeNode's `subs r5,r0,#0; bge` | sign of `0x2000`; T-238 §4 byte-checked the `bge` at `0x4005C52C` | CONFIRMED (in-image) |
| The `== 1` caller is off the unmount path | T-238 §5 graph (`0x40064804` absent from the 118-function unmount-reachable set); not re-run here | CONFIRMED (inherited, scoped) |

Byte-identity across the prior verification: T-236 §4.3 and T-238 claim 4 record the same four
words and the same contract; this task's decode agrees word-for-word. Claims **T241-C1…C4**
(contract, return, clobbers/no-stack, callee identities) = **PASS**.

---

## 3. "Referenced nowhere": the variant's distinct qualitative difference

### 3.1 Method (whole-slice, own scans)

1. Aligned-word scan of all 3,727,616 words for `B`/`BL` whose recomputed target is
   `0x40002740` (A32 cond=0xE, bits 27:25 = 101).
2. Aligned-word scan for `BLX(immediate)` (cond=0xF) reaching it, including the `H` bit.
3. Aligned-word scan for any literal word equal to `0x40002740` (LDR-literal / table slot).
4. Function-index lookup (`research/tooling/firmware-2.00-app-index.json`).
5. Dispatcher table inspection at `0x40002768…0x40002784`.
6. Fall-through control: is the word immediately before `0x40002740` a terminator?

### 3.2 Result

| Probe | Hit |
|---|---|
| `B`/`BL` targeting `0x40002740` | **0** |
| `BLX(imm)` targeting it | **0** |
| aligned literal word = `0x40002740` | **0** |
| index `by_addr(0x40002740)` | **absent** (not even a Ghidra auto-function) |
| dispatcher table words `0x40002768..0x40002780` | `E320F000, E320F000, 0x40002700, 0x40002720, 0, 0x40002710, 0x400026F0` — no entry |
| word at `0x4000273C` (immediately before) | `E12FFF1E` = `bx lr` → no fall-through entry |

For contrast, the same scans recover the referenced gadgets:
`0x40002618` ← 3 `BL` (`0x4000116C`, `0x40001224`, `0x400026F4`);
`0x40002720` ← 1 `BL` (`0x40001168`), 1 `B` (`0x4000274C`, from the merged routine) and 1 table
word (`0x40002774`); `0x40002660` ← 2 `BL` (`0x40002714` inside `0x40002710`, and `0x40002744`
from the merged routine). The scans are demonstrably able to find references to the neighbouring
gadgets, so a zero on the merged entry is not a dead scanner.

**Second, related fact (own scan, not in T-236 §4.3):** the merged routine's D-clean callee
`0x40002660` (the **DCCSW** loop) also has no demonstrated live invocation. Its only two `BL`
callers are `0x40002714` (inside `0x40002710`, dispatcher table entry 4) and the merged entry
itself; the seven named `BL 0x40002750` sites all load `r0 = 0x200` (raw imm field `0xC02` = `2
ror 24`), which the dispatcher maps to `0x400026F0` → **`0x40002618` (DCCISW)**, not the DCCSW
loop. So the merged round would be the first invocation of **both** `0x40002740` and, through
it, `0x40002660`. The *cleaned-line* semantics have a live precedent (DCCISW at `0x40002618`,
2026-11-30), but this clean-only loop form does not.

### 3.3 Scoping of the negative (what these scans cannot see)

The scans are aligned-word A32 scans over this one APP slice. They **cannot** rule out:
computed/register targets (`BLX Rn`, `ldr pc,[…]` with a computed index), a table whose base is
not an aligned word equal to the VA (relocated tables, `+base` arithmetic), Thumb-mode entries,
entry from another stage/overlay or a subsequent boot phase, or self-modifying dispatch. The
function index covers 38.5 % of slice bytes and records only direct `BL`/`BLX(imm)` edges.
"Unreferenced" here means precisely: **no direct A32 reference, literal or dispatcher-table slot
in this slice reaches `0x40002740`; no index record contains it; no fall-through precedes it.**
Claims **T241-C5** (unreferenced by these means) = **PASS (scoped)**; **T241-C6** (the DCCSW
loop has no demonstrated live caller) = **PASS (scoped)**.

---

## 4. DCCSW vs DCCISW: why clean-without-invalidate is sufficient for the fetch

The validated round used **DCCISW** at `0x40002618`: clean the line to the point of unification
(PoU) *and* invalidate the L1 D copy. The merged routine uses **DCCSW** at `0x40002660`: the same
set/way clean, **without** invalidation. The placement line therefore remains in L1 D after the
merged pop — clean, and content-identical to what was just written to the next level.

Argument, step by step:

1. **The clean is what publishes the bytes.** `DCCSW` writes the dirty placement line (the
   host-written shim plus counter, host stores that ran on the writing core) out to the PoU. The
   PoU for the fitted Cortex-A7 is the L2/next level; the bytes are then visible to any
   subsequent fetch that misses L1 I.
2. **The I-fetch does not consult L1 D.** On the A7 the L1 is Harvard-split; an instruction miss
   is serviced from the PoU, not from the L1 data cache. So whether L1 D still holds a copy is
   irrelevant to the fetch path. `ICIALLU` (from the tail gadget) invalidates the L1 I lines, so
   the next fetch of `0x40E4E900` misses L1 I and is served by the level the clean just wrote.
3. **Leaving the line present is not a stale-data hazard.** Post-clean the L1 D copy and the
   next level are identical, so any later L1 D hit returns the same bytes. The only way the
   leftover copy could matter is if another master wrote the line between the host write and the
   clean — and in that case `DCCISW` would be equally wrong, because it also cleans (writes the
   line out) *before* invalidating. On this single-writer assumption the two operations are
   equivalent for the fetch; the difference is immaterial.
4. **Degenerate case.** If the placement line was not dirty in L1 D at all (the host write
   landed only in L2/DRAM), `DCCSW` is a no-op and `ICIALLU` still forces the fetch to the level
   that already holds the bytes. The merged operation is then also sufficient.
5. **Ordering.** The loop ends with `DSB` before `bx lr`; the tail gadget executes `DSB` then
   `ISB` after `ICIALLU`, so the invalidation is complete and synchronised before FreeNode
   returns and the payload is later fetched.

Conclusion: the clean-only form is expected to be sufficient for the *fetch*. It is the
**INCONCLUSIVE** outcome below — not this argument — that would make the DCCSW nuance the first
suspect if the free happens and the counter does not move. Claims **T241-C7** (DCCSW suffices
for the fetch under the same-core/32 KB premises) = **PROVISIONAL** — correct as ARM semantics,
but untested on this device in this form.

---

## 5. The plan that was implemented (M1)

`python3 -I tools/h12/sidc-payload.py --plan --merged` prints it; the default `--plan` is
untouched. One new module constant `MERGED_GADGET = 0x40002740`; one new body
`_round_body_merged`, dispatched from `run_round(..., merged=True)` on the same `Link`.

```
P0  baseline: hook block == family; placement stability double-read (separated by a head read)
P1  write + verify the 32-byte A6 shim at 0x40E4E900 / 0x40E4E910
P2  ONE pop under 0x40002740
      install merged gadget in [+0x890]; verify
      pre-merged-pop heads
      OWNER card-OUT -> unmount -> FreeNode -> merged DCCSW + ICIALLU -> returns 0x2000
      post-merged-pop heads  (MUST differ from pre; else abort 21)
      payload blocks (must still be A6)          -> else abort 22
      counter (must still be the seed)           -> else abort 23
      restore family + verify BEFORE the reseat  -> else abort 30
      OWNER card-IN; placement must be unchanged -> else abort 31
P3  ONE pop under 0x40E4E900 (the unchanged shim)
      pre-payload placement; install payload; pre-pop heads
      OWNER card-OUT
      counter / heads / COLDDATA tail reads
      heads must have moved                      -> else abort 42
      payload blocks unchanged                   -> else abort 43
      restore family + verify BEFORE the reseat  -> else abort 50
      OWNER card-IN
P4  final counter, final hook block, final placement block
```

Every abort path that can fire while the hook is dirty calls `restore()` in the body before
returning; `_cleanup` (T-240, unchanged) is the backstop with its 5-attempt budget and loud
warning, exit 70/71. All writes are fixed offset + fixed value followed by a read-back, so a
`Link` reconnect can only repeat an idempotent operation.

**Two invariants added by this variant (beyond the validated round):**

* *The heads must move at the merged pop.* This is the live proof that the invocation ran and
  returned `>= 0`: FreeNode's `subs r5,r0,#0; bge` refuses to complete the free on a negative
  return, so a non-moving head pair means the hook was not reached or its return failed the
  signed test. Grounding: in the 2026-11-30 round the head pair moved at **every** pop
  (pop 1 free head node[83] → node[55]; pop 2 node[89] → node[55]; the payload pop freed
  node[55] with `node[55].next = node[89]`, the pre-pop head).
  *Scope:* the check is `post != pre`. A free list whose head returned to the same node at one
  single-node pop would defeat it in principle; every observed pop moved it, and the counter
  remains the primary PASS criterion. The tool logs both pairs so a wrap is visible.
* *The counter must still be the seed after the merged pop.* The payload has not been installed
  at that point, so a moved counter would mean something ran that should not have; the plan
  aborts (23) rather than continuing.

**Gate (M5):** `--run --merged` and `--run` both require
`--i-understand-this-is-owner-gated`; the refusal path is unchanged and is re-tested.

---

## 6. Pre-declared outcomes for the live merged round (copied from `XHF-416`)

These were recorded before any run and become the contract only if the owner grants the go:

* **PASS:** COUNTER `0x5A5A0000 → 0x5A5A0000 + n` (n = 1 expected, walk-consistent) via the
  two-pop sequence → proves BOTH the merged single-pop recipe AND that an unreferenced resident
  routine is invocable through the hook.
* **INCONCLUSIVE:** the merged pop's free happened (heads moved — the gadget ran and returned
  ≥ 0) but the payload pop's counter did not move → the merged recipe's cache semantics
  insufficient (the DCCSW-without-invalidate nuance becomes the first suspect); re-plan.
* **FAIL:** hang/crash at either pop → power-cycle (volatile); SD check; COLDDATA tail/byte-14 at
  the next session. The unreferenced-routine risk realized is a named, informative outcome —
  evidence against invoking dead code, recorded either way.
* **ANOMALY:** a count inconsistent with the walk-pair → stop and investigate.

The merged round reuses every operational guard from the validated round: the baseline aborts,
the restore-before-reseat discipline, the no-host-file-ops rule, and the reseat-resilient `Link`.

**The risk this variant carries, stated plainly:** the validated round invoked three routines
that the image itself references (and two of them were exercised live for the first time that
evening). The merged variant's entry has **no caller, no literal, no table slot, not even a
disassembler function boundary in the shared index**. It is resident, aligned, contract-safe by
inspection and adjacent to live code — but "it is in the image" is not "it has ever been
executed", and no static analysis can close that gap. If the live round is approved, this is a
deliberate first invocation of dead resident code, and PASS would prove invocability as well as
the cache recipe; FAIL is informative and bounded (the shim/hook are restored before every
reseat, and the placement is power-cycle-volatile).

---

## 7. Evidence: tool, suite, grades

### 7.1 Grades

| Req | Claim | Grade | Evidence |
|---|---|---|---|
| M1 | selectable merged plan, P0–P4, must-move + restore-before-reseat | **PASS** | `--plan --merged`; `_round_body_merged` |
| M2 | default `--plan` / `--check-image` byte-identical; T-240 suite unmodified | **PASS** | `649ba660…300` / `a375d2e7…0157`; t240 17/17 |
| M3 | stub-proven, distinct paths, merged sha pinned | **PASS** | `tests/t241-merged-round.py` 18/18, incl. 3 mutations |
| M4 | report with byte re-derivation, unreferenced risk, DCCSW argument, outcomes | **PASS** | this report |
| M5 | owner gate unchanged | **PASS** | `--run --merged` without the flag → rc 2, REFUSING |

### 7.2 Suite results

```
$ python3 -I tests/t240-reseat-resilience.py --check
T-240 reseat-resilience: 17/17 checks PASS

$ python3 -I tests/t241-merged-round.py
T-241 merged round: 18/18 checks PASS
```

`t241` checks: default plan/check-image identity; merged plan pinned SHA and text (names
`0x40002740`, warning present, `0x40002618`/`0x40002720` absent); 2 pops vs 3; both gate refusals;
(a) clean round — 4 hook writes `[merged, FAMILY, payload, FAMILY]`, counter `0x5A5A0001`,
heads `+0x40`, 5 sessions; (i) the default round on the same stub still writes 6 hook blocks with
both referenced gadgets (distinctness); (b) a drop racing the first post-merged-pop read — the
reactive reconnect fires, 6 sessions, counter advanced; (c) no free at the merged pop → rc 21,
family restored in-body, payload never installed; (c2) the merged pop returning `< 0` → same
heads-do-not-move abort 21; (d) counter moved during the merged pop → rc 23 + restore; (e) no
free at the payload pop → rc 42 + restore; (f) at both card-IN events the most recent `+0x890`
write is the family.

Three **mutations** prove the suite is not vacuous (source-level patches, never written):
ignoring `--merged` makes (a) fail; dropping the merged heads gate makes (c) return `rc 42`
instead of 21; moving the restore after the card-IN makes (f) fail. An earlier draft of (f) was
structurally vacuous (it searched forward for the card event and could not fail); it was replaced
by the "last hook write before each card-IN" assertion, which the M3 mutation now exercises.

### 7.3 Reproduction

```sh
# default (must stay byte-identical)
python3 -I tools/h12/sidc-payload.py --check-image
python3 -I tools/h12/sidc-payload.py --plan | shasum -a 256   # 649ba660…300
# the merged plan (offline; prints, sends nothing)
python3 -I tools/h12/sidc-payload.py --plan --merged | shasum -a 256  # b7cea08b…c3a
# suites
python3 -I tests/t240-reseat-resilience.py
python3 -I tests/t241-merged-round.py
```

Byte re-derivation (read-only; uses the shared library, no new decoder):

```sh
python3 -I - <<'PY'
import sys, struct; sys.path.insert(0, 'scripts/analysis'); import xhalf
s = xhalf.load_slice('app')
for va, n in ((0x40002740, 4), (0x40002720, 4), (0x40002660, 9)):
    print(hex(va), [f"{struct.unpack_from('<I', s.read(va-0x40000000+4*i, 4))[0]:08X}"
                    for i in range(n)])
PY
```

### 7.4 Residual / what only a live round can confirm

* Whether `0x40002740` executes at all on the device (no static method can show this).
* Whether DCCSW's clean reaches the point the fetch reads under the fitted L1 D geometry — the
  same 32 KB conditional T-238 §6(f) already carries for the DCCISW round; if the L1 D is 64 KB
  (256 sets) the loop covers sets 0–127 only and the shim at set 164 is under-covered, for the
  merged loop exactly as for `0x40002618`.
* Whether every card-OUT performs a fresh free walk (the heads must move); observed at all three
  pops of the 2026-11-30 round, not proven general.
* The current plan reads the counter once after the merged pop and once at the payload pop; the
  live run's log is the evidence for both invariants. Nothing here replaces that.

### 7.5 Next smallest experiment

If and only if the owner grants the go: run `--plan --merged` first, then
`--run --merged --i-understand-this-is-owner-gated` with the owner present, one pop per reseat,
and record the pre/post head pairs and the P4 counter against the pre-declared outcomes above.
No additional code, extraction or probe is needed; the round is otherwise identical to the
validated one minus one reseat cycle. A cheaper discriminator does not exist for the dead-code
question — it is a runtime property.
