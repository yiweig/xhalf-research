# T-326 — the corrected m4c image (m4c2) and the PA-0 read session preparation

> **STATUS: INVESTIGATOR EVIDENCE, pending the T-325-role independent validation.**
> Emulator-only, static, offline. **No live session is approved; nothing was armed;
> no USB device was opened; no camera was contacted.** The broken m4c image stays
> pinned and byte-identical (`76a9fef7…`, the negative control). No Linear/Notion
> write; no canonical finding promoted. The lead commits (the gates were re-run by
> the investigator; the lead re-runs them before committing).

Task: **T-326 (XHF-551)**, the correction of the X113 (XHF-550) defects named by
the T-325 validation, and the preparation of the corrected PA-0 read session.
Inputs: T-324 (`12b4563`), T-325 (`016b77e`, §5b B1–B9 and §10 the named next),
the T-323 plan @ `787aa8d` (its dated BLOCKED addendum), the shared builder
`scripts/disassembly/t289_cprime_image.py` (unchanged), and the tool's
`use_m4c_image` (read-only).

ID-series rule observed: pre-X Failures are spelled out in full ("Failure F107",
"Failure F109", "Failure F110"); Findings in the colliding range are qualified
("Finding F102", "Finding F109", "Finding F110").

## 0. Headline

1. **The corrected image is built, dual-encoded and gated.** 105 words / 420 B,
   entry layout B `0x40E4EF10`, sha `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db`;
   the repo encoder and clang produce **byte-identical** streams (both hashes
   recorded, §2).
2. **The X113 defects are fixed at the byte level.** The copy end lives only in
   `r3` (recomputed at the loop setup, never reloaded); the checksum lives only in
   `r12`; there is **no `[r12,#k]` load in the loop** and **no write to the end
   register**; `arg1` is a **fixed `0x160`, unused and unread** (the documented
   choice); the bound refusal stores **its own code `0xE0`** (D5).
3. **Every gate is green: 159 checks, 0 FAIL** (`t326_pa0_tail_gates2.py`;
   the sealed runs are two byte-identical runs, §5). The canary copies 88/88 in order over five windows including
   `[0x160,…)` and the final shifted round; **both X113-reintroduction mutants
   fail**; the **pinned broken image fails** (the standing negative control).
4. **The session parameters are ready for the lead's plan update**: the range
   `[0x160,0x5000)`, the exact 58-pair round list (§7), the pre-declared outcomes
   (§8), and the storage proposal (§9). The independent validation (the T-325
   validator role) follows; one validator at a time.

## 1. Provenance (all pins re-hashed by the gate, fail closed)

| Item | SHA-256 | Notes |
|---|---|---|
| Tool `tools/h12/sidc-payload.py` | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` | the T-313 pin; **unchanged** (not edited) |
| Pinned broken m4c (107 words / 428 B) | `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72` | **unchanged**; the negative control |
| **Corrected m4c2** (105 words / 420 B) | `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db` | new; built by `t326_m4c2_image.py` |
| Builder `scripts/disassembly/t326_m4c2_image.py` | `47f8661007541a8c9bdd9b60a46ee34bac71fae4a0aca3aaddc7da60bcc5aad8` | new; self-check 21/21 |
| Driver `scripts/disassembly/t323_pa0_tail_probe.py` | `725a779c24cf6b58aa0fa2857bed64b4ee9875ea5aeaf1e366405d730d72f038` | updated (T-326 delta) |
| Gate `scripts/disassembly/t326_pa0_tail_gates2.py` | `df82c59264b2676127e9b102f70fe6f2065e216948a135cd62280dc404db91e7` | new |
| `scripts/disassembly/t289_cprime_image.py` | `4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b` | shared builder, unchanged |
| T-323 plan | `b692ffc81dddc38c9d9a6c84313ba17eb4b3548c699c039b32493439e2c6013d` | the dated addendum (lead-owned; not edited) |
| Round-1 capture (sound, m4) | `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` | the `PA 0x3C = 0` provenance |
| Other pinned images | m4 `2f583e99…`, m4i `93beb5c8…`, m2s `40837405…`, m2w `108d1ad9…`, T-249 `10ef7121…`, m2 `f394cb07…`, m1 `d5e0e2a6…`, s1s `b139e2f1…`, A6 payload `8cb23727…`, read-out `66e37acf…` | **all re-hash to their recorded values** (gate A7) |

Source byte ranges below are **image word indices** (word *i* at `A + 4i`,
`A = 0x40E4EF10`) and end-exclusive PA/VA ranges. The image is never imported as a
flat firmware image: only the pinned 105-word program is executed, in the S4
model, on emulator-only paths.

## 2. The corrected image in plain words

### 2.1 The loop fix (the X113 blocker)

Broken m4c, words 60–69 (T-325 §2.1): the end is stashed at `OUT+0x3C` (w22), then
`mov r12,#0` (w62) zeroes the block register for the checksum, then
`ldr r2,[r12,#0x3C]` (w63) reloads the end from **VA `0x3C`** (=0 at runtime), so
`cmp r1,r2; bhs` exits on the first iteration; w68 (`add r12,r12,r2`) would also
sum into the block register.

Corrected loop (words 57–66, sha-pinned):

```
w57  E28C0040  add  r0, r12, #0x40   ; dest = OUT+0x40
w58  E59C1008  ldr  r1, [r12, #8]    ; src = arg0 (reloaded; r1 was reused by the gates)
w59  E2813E16  add  r3, r1, #0x160   ; THE END, recomputed (r3 was clobbered by the gates)
w60  E3A0C000  mov  r12, #0          ; THE SUM starts at 0 (a different register)
w61  E1510003  cmp  r1, r3           ; the cursor against the END IN r3
w62  2A000003  bhs  w67              ; end-exclusive
w63  E4912004  ldr  r2, [r1], #4     ; the source, in order
w64  E4802004  str  r2, [r0], #4     ; the destination, in order
w65  E08CC002  add  r12, r12, r2     ; the checksum, never the end register
w66  EAFFFFF9  b    w61              ; back to the head (target recomputed: w61)
```

- The end is **never reloaded** and **never written** by the loop; the sum is in
  `r12` and the end in `r3`. There is **no `[r12,#k]` load anywhere in the image**
  (gate B5) and **no `[r12,#0xC]` load at all** (gate B4, with the broken m4c's
  w14 as the positive control that the canonical scan can see one).
- The loop is **independent of PA `0x3C`**: with `PA 0x3C = 0x5000` (the X113
  trigger value) the canary still copies 88/88 (gate F11).
- `rdone` restores `r12 = OUT`, records `RES_SUM`, `RES_COUNT = 88`,
  `RES_MAGIC = READ`, `RES_STATE = 1`; then **reloads `r3 = TTB`** before the unmap
  (the loop held the end in r3). `L1[0]` is stored 0, DCCMVAU + DSB + TLBIMVA +
  DSB + ISB, read back to `OUT+0x3C` (`RES_L1_POST`), and a non-zero read-back
  stores `0xE5` (the restore-verify refusal path is REACHABLE — gate D9).

### 2.2 `arg1`: a fixed `0x160`, unused and unread (decision, and why)

`arg1` is **not a length**. The image never reads `[r12,#0xC]`; the request's
`arg1` field is host data only. The head computes the fixed end
`arg0 + 0x160` and refuses if it leaves the page (`> 0x10000`, unsigned):

```
w12  E59C0004  ldr r0,[r12,#4]       ; mode
w13  E59C1008  ldr r1,[r12,#8]       ; arg0 (the read start)
w14  E3A020E0  mov r2,#0xE0          ; D5: the refusal code; arg1 NOT read
w15  E3500004  cmp r0,#4
w16  1A000048  bne store             ; mode refusal -> 0xE0
w17  E3A00801  mov r0,#0x10000
w18  E2813E16  add r3,r1,#0x160      ; the FIXED end
w19  E1530000  cmp r3,r0
w20  8A000044  bhi store             ; bound refusal -> 0xE0 (D5 FIXED)
```

**Why fixed (option b), not a real length (option a):**

1. **The tool's mode-4 `memread_sweep` hard-requires `RES_COUNT == 88`**
   (`count == MR4_COUNT`, no `hard=False`). A short `arg1=0x40` round would report
   `count = 16`, and the tool — which this task may **not** edit — would label it
   **ANOMALY**, not PASS. Gate F13 demonstrates exactly this on the emulator: the
   same 88-word copy labels `PASS` for `arg1=0x160` and `ANOMALY` for `arg1=0x40`.
   A short final round would therefore either require a tool edit (a pin change)
   or be mislabelled by the tool.
2. **It keeps the validated C' semantics** (`RES_COUNT = 88`, the checksum over the
   copied 88 words, the same sweep), shrinking the change surface to exactly the
   X113 defects.
3. **The shifted final round is a free control**: `[0x4EA0,0x5000)` overlaps the
   last full round `[0x4E60,0x4FC0)` over `[0x4EA0,0x4FC0)` (0x120). The overlap
   words must agree between the two rounds — gate C2 checks all 72 words.
4. **No host-controlled length enters the copy bounds.** The only computed
   addresses are `arg0` and `arg0+0x160`; the page bound protects both. `arg1` is
   inert on every `arg1 ∈ {0x40, 0x160, 0x9999}` at a fixed `arg0` (gate F12).

The cost is the 0x120 overlap (a re-read of the same memory; safe, and a control).
The alternative (a real length) would give a contiguous `[0x4FC0,0x40)` final round
but needs a tool change and a new sweep contract; it is recorded as not chosen.

### 2.3 D5: the refusal code

`mov r2,#0xE0` at w14 sets the code once, before the mode and bound checks; both
refusals store `0xE0`. All other refusal codes are unchanged: `0xE2`
(TTBR0/TTBCR/DACR), `0xE3` (L1[0]≠0), `0xE4` (L2≠0x5615), `0xE5` (restore verify).
Gate D: **every path is REACHED and stores its code** — including the bound
(`arg0=0xFF00` → `0xE0`, **not** `arg1`) and the restore-verify (`0xE5`).

### 2.4 Everything else (the validated C' design, kept)

The in-image refusals; the measured TTBR0 (`0x3F00404A`), TTBCR (`0x21`), DACR
(`1`) gate; the 16 `0x00005615` L2 words; `L1[0] == 0` recorded before the map;
IRQ/FIQ masked (`cpsid if`, once) **after** the `n==2` guard exits and restored by
one `msr cpsr_c`; the `n==2` no-op (12 steps, no MMU/CP15/barrier event — gates
E1/E2); AAPCS (no write to `r4–r11/sp/lr`: `abi_gate_current()` empty, the widened
classifier empty, the same `r4–r11/sp/lr` sentinels on the happy path, every
refusal and `n==2` — gate G1/G3/G4); layout B; the `ldr pc,[pc,#0] ; nop ; TAIL ;
OUT` tail (the tool's `zp_image()` contract).

Size: **105 words / 420 B** — inside the 27-block / 432-B layout-B span with 12 B
of margin, and clear of object 1's `+0x400` block (`0x40E4F0E8`) by `0x38`.

### 2.5 The dual encoder

The program is assembled by the repo's encoder (the `enc_*` helpers of
`t289_cprime_image.py`) **and** by clang (`--target=armv7-none-eabi`), then both
byte streams are hashed:

| Encoder | bytes | SHA-256 |
|---|---|---|
| repo encoder | 420 | `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db` |
| clang | 420 | `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db` |

They agree byte for byte (gate B26/B27, builder S13/S14). capstone 5.0.7 and the
t289 independent decoder re-derive every branch/literal target (gate B23/B25).

## 3. The full corrected image (105 words)

```
0xE59FC180 0xE58C0018 0xE58C101C 0xE59C3020 0xE2833001 0xE58C3020
0xE59F216C 0xE1530002 0x1A000053 0xE10F2000 0xE58C2038 0xF10C00C0
0xE59C0004 0xE59C1008 0xE3A020E0 0xE3500004 0x1A000048 0xE3A00801
0xE2813E16 0xE1530000 0x8A000044 0xEE122F10 0xE59F3130 0xE1520003
0x13A020E2 0x1A00003F 0xEE122F50 0xE3520021 0x13A020E2 0x1A00003B
0xEE132F10 0xE3520001 0x13A020E2 0x1A000037 0xE59F1104 0xE3052615
0xE3A00010 0xE4913004 0xE1530002 0x13A020E4 0x1A000030 0xE2500001
0x1AFFFFF9 0xE59F30E4 0xE5932000 0xE58C2034 0xE3520000 0x13A020E3
0x1A000028 0xE59F20D0 0xE5832000 0xEE073F3B 0xF57FF04F 0xE3A00000
0xEE080F37 0xF57FF04F 0xF57FF06F 0xE28C0040 0xE59C1008 0xE2813E16
0xE3A0C000 0xE1510003 0x2A000003 0xE4912004 0xE4802004 0xE08CC002
0xEAFFFFF9 0xE1A0200C 0xE59FC070 0xE58C202C 0xE3A00058 0xE58C0028
0xE59F2078 0xE58C2030 0xE3A02001 0xE58C2024 0xE59F3060 0xE3A02000
0xE5832000 0xEE073F3B 0xF57FF04F 0xE3A00000 0xEE080F37 0xF57FF04F
0xF57FF06F 0xE5932000 0xE58C203C 0xE3520000 0x13A020E5 0x0A000000
0xE58C2024 0xE59C2038 0xE121F002 0xE59C0018 0xE59C101C 0xE59FF000
0xE320F000 0x4005B90C 0x40E4EB00 0x5A5A0001 0x3F00404A 0x3F006000
0x3F004000 0x3F006001 0x52454144
```

Pool (first-use order): `OUT, SEED1, TTBR0, L2, TTB, L1E, RES` (7 words).

## 4. The gates — every result

`python3 -I scripts/disassembly/t326_pa0_tail_gates2.py` → **159 checks, 0 FAIL**
(two consecutive runs byte-identical; see §5).

| Section | Checks | Result |
|---|---|---|
| A provenance pins (tool, all 11 images, the t289 builder, the builder, the driver, the plan, the capture) | 10 | 10/10 |
| B the corrected image's static facts (the loop, the D5 word, the bound, the tail, the pool, the refusals, the CP15 gate, the restore-verify, the n==2 exit, capstone, the dual encoder, the ABI) | 30 | 30/30 |
| C the S4 emulation of all 58 requests over a full distinct PA page (exact copy, sum, count, magic, OBS_L1, CPSR, L1_post, two L1 writes, L1[0]=0, in-window writes, the tool's sweep PASS) + the 0x120 overlap control + the exact union | 4 | 4/4 (58/58 rounds) |
| D every refusal path REACHED (mode/bound → 0xE0, TTBR0/TTBCR/DACR → 0xE2, L2 → 0xE4, L1[0] → 0xE3, restore-verify → 0xE5) | 9 | 9/9 |
| E the n==2 no-op (12 steps, no MMU/CP15/barrier event, only the save/counter slots, sentinels intact) | 2 | 2/2 |
| F the canary (5 windows incl. `[0x160,…)` and the final round), markers, **both mutants FAIL**, **the pinned image FAILS**, PA-0x3C independence, arg1 inertness, the tool's ANOMALY reason | 14 | 14/14 |
| G the ABI write-set + sentinels (`abi_gate_current()`, `t300-abi-gates.py` 13/13, the r4–r11/sp/lr sentinels on every path) | 4 | 4/4 |
| H the Failure-F107 read-mutants (26: the counter/mode/bound loads, the bound **base**, the loop reads, the refusal compares, the table targets, the driver's checks) | 53 | 53/53 (26/26 bite) |
| I the t306 suite + the mutation controls (re-run only) | 2 | 2/2 |
| J the dry-run determinism (58 rounds, two identical traces, the pinned command count, the guard behaviour, the C-3 re-guard, `--plan` twice, the default sends nothing, `--run` rc 2 twice, source order, the git-ignored capture path) | 21 | 21/21 |
| K the SENTINEL RULE demonstration (NOTHING COPIED on a copying-nothing round; the corrected image overwrites the sentinel) | 4 | 4/4 |
| L the round list / coverage / the excluded short round | 6 | 6/6 |
| **Total** | **159** | **159/159** |

### 4.1 The canary (the vehicle adequacy)

The harness plants a distinct value at **every** word of the requested window
(`0xB0B00000 | pa`), overrides the **first, middle and last** words with
`0xC0DE0001/2/3`, sets the runtime `PA 0x3C = 0`, plants a decoy `0xDEAD0000` just
past the end, and requires: the full 88 words copied **in order** (`data == want`),
exactly 88 destination writes at `OUT+0x40+4i` in order, no write past the window,
`RES_COUNT = 88`, `RES_SUM` = the sum of the copied words, `RES_STATE = 1`,
`L1[0]` restored and verified, the sentinels intact.

| Case | Result |
|---|---|
| `[0x160,0x2C0)` | 88/88, markers 0/44/87, sum `0xED0AAEAA`, restore OK |
| `[0x2C0,0x420)` | 88/88, sum `0xED0B238A` |
| `[0x27E0,0x2940)` (the middle) | 88/88, sum `0xED17772A` |
| `[0x4D00,0x4E60)` | 88/88, sum `0xED23CACA` |
| `[0x4EA0,0x5000)` (the final shifted round) | 88/88, sum `0xED2454EA` |
| **mutant: the X113 w62/w63 reload** (stash + `ldr r2,[r12,#0x3C]` after `mov r12,#0`) | **FAIL — 0/88**, 0 destination writes, no abort (it reads VA 0x3C = 0 and exits) |
| **mutant: the w68-class end corruption** (`add r3,r3,r2`) | **FAIL — it writes one word past the requested window (89 destination writes) and aborts at `OUT+0x1A0`** |
| **the pinned broken m4c** (`76a9fef7…`) | **FAIL — 0/88, 0 destination writes** (the standing negative control) |

The end-corruption mutant copies the correct first 88 words and then overruns: the
honest statement is that the mutant **does not stop at the requested end** (it
writes past it and aborts), which is exactly the failure the canary test exists to
catch (a bare "exact-stop" test would also fail on the abort).

### 4.2 The Failure-F107 read-mutants (26/26 bite)

Each changes **what is READ**, and each is shown to pass on the real bytes and fail
on the mutant (or to miss on a fault input). The image-level ones are assembled and
executed (not predicate flips): the counter **load** (the n==2 guard's read), the mode **load**, the bound **addend** (0x160→0x164 refuses an
in-range `0xFEA0`), the bound **base** (`r1`→`r2`: the required address/base mutant
— `arg0=0xFF00` is refused by the real image and accepted by the mutant), the
source **offset** (`[r12,#8]`→`[r12,#0xC]` copies the wrong address), the loop
**compare register** (`r3`→`r2`), the loop **end addend** (0x160→0x164 over-copies),
the **swapped compare operands**, the **bound-branch target** (store→gate: maps
L1[0] then reads out of page), and the **loop-back target** (head→rdone: one word).
The predicate ones read the real objects: the arg1-load scan, the L1 index, the L2
start, the restore index, TTBR0/TTBCR/DACR, the TTB/L1E literals, the L2 word, the
`.brn` needle, the grid end, the grid page bound, the sentinel predicate, the
free-head compare, the image sha. For the bound compare, the **base** is mutated
(not only the branch) as the standing address/base rule requires.

### 4.3 The S4 sweep (all 58 requests)

For every planned request the real corrected words run on the S4 machine with a
full distinct PA page: no abort; `RES_STATE=1`, `RES_COUNT=88`, `RES_SUM` = the sum
of the **captured** data; `RES_MAGIC=READ`; `RES_OBS_L1=0`; `RES_CPSR=0x6000001F`;
`RES_L1_POST=0`; exactly two `L1[0]` writes (map + unmap) and `L1[0]=0` at the end;
every write inside `{L1[0]} ∪ [OUT, OUT+0x1A0)`; the data equals the requested
source words in order; the tool's own mode-4 `memread_sweep` labels every round
**PASS**. The overlap control: rounds 57 and 58 agree on all 72 overlap words.

### 4.4 The sentinel rule (new standing rule, implemented)

Before each pop the driver pre-fills the output data area with a nonzero sentinel
(`0x5EED0000 | (arg0+4i) & 0xFFFF`) through a **scoped in-process wrap** of the
tool's `mr_prestate_blocks` (the tool file is **not** edited; the wrap is restored
after the session). After the round, a data area that still holds the sentinel is
reported **`NOTHING COPIED (ANOMALY)`** — never as zeros; a refusal is still
reported as `REFUSED` (the sentinel surviving a refusal is expected and is not
misreported). The demonstration: the pinned broken image in the same harness stops
at round 1 with
`T323 ROUND 01: NOTHING COPIED (ANOMALY) -- the output data area still holds the
pre-pop sentinel for [0x0160,0x02c0); the image did not copy`. The corrected image
overwrites the sentinel in a normal round (0/88 sentinels survive). This also
mitigates the T-325 B8 defect (the stub's abort path no longer masks an abort as a
silent pass: it surfaces as NOTHING COPIED). **Scoped negative:** a real PA-0 page
that equalled the sentinel pattern at all 88 words would be misreported as NOTHING
COPIED — a safe stop, never a false PASS; the pattern is round-derived and 88/88
coincidence is negligible.

### 4.5 The standing suites (re-run only, not edited)

- `tests/t306-driver-safety.py`: **145/145 properties PASS**, 27,090 runs, rc 0.
- `tests/t306-mutation-controls.py`: **20/20 bite**, originals unchanged (SHA-256
  re-verified), rc 0.
- `tests/t300-abi-gates.py`: **13 checks, 0 FAIL**.
- `tests/t289c-m4c-image-audit.py`: **31 checks, 0 FAIL** (it pins the **broken**
  image, unchanged; it is not vehicle evidence — T-325 B6).

Scope note: the t306 suite covers the tool + t294 + t300, **not** the new t323
driver; the driver's live-path coverage is the stub + these gates. `tests/
t325-validation.py` pins the old driver sha `03eeeb38…` and therefore no longer
runs green by design — it is not a T-326 gate (the T-325 report is historical).

## 5. The dry run, the default mode and `--run`

- `--plan`: 58 rounds, **14,793 commands** (`CMD` lines), the plan output
  byte-identical across two processes (its sha is report-dependent: the plan
  prints the companion report's sha), the command-tuple trace byte-identical
  across two in-process runs (sha
  `eb74beb52a5bfa1dc8eeeb039f825ebe60d73648bffde20584e89351eecbe09d`; the trace is
  command tuples only, so it is report-independent); only the
  allowed PTP ops `{0x1002, 0x1014, 0x1027, 0x1007, 0x1008, 0x1009}`; the guard
  opens, round 1 opens `0x123A` then the `0x124A` baselines; the `.brn` guard
  refuses a card with `UPDATE.BRN` and the C-3 re-guard refuses after a reconnect.
- The **default (no-argument) mode sends NOTHING** and is byte-identical to
  `--plan`.
- `--run` returns **rc 2 with AND without the owner flag**, opening **no USB**:
  - without the flag: the argument gate;
  - with the flag: preflight + the adequacy gate (the corrected canary passes and
    the broken negative control fails, as required) and then the **`SESSION_APPROVED
    = False`** gate — no live session is approved for T-326. The source order
    (gate J14) shows the `SESSION_APPROVED` refusal precedes `_load_writer()` and
    `Link(`, so the transport is never constructed.
- The raw live capture is written under the **git-ignored**
  `firmware/extracted/` tree (gate J16): commit only reports and hashes, never the
  PA-0 bytes.

**Sealed runs:** `t326_pa0_tail_gates2.py` twice byte-identical (rc 0, exit 0);
`t326_m4c2_image.py` self-check twice byte-identical (21/21). The gate output SHA
is recorded in §11 with the report present.

## 6. The T-325 §5b defects, one by one

| T-325 defect | T-326 disposition |
|---|---|
| B1 (the w16 "overwritten" wording) | The corrected image does not load arg1 at all; the report states "never read" for the corrected image and scopes it to the 105 words/A32 |
| B2 ("cannot copy two words") | The corrected image has no such conflation; the mutant demonstrates the end-corruption overrun |
| B3 (the 32-bit wrap edge) | Kept as a documented residual: `arg0 > 0xFFFFFE9F` would wrap the bound; unreachable on the fixed driver grid (max `0x4EA0`); the driver's `check_chunks` separately enforces `arg0+arg1 ≤ 0x10000` |
| B4 (the "words copied 88" print) | The misleading BOUND-PROBE line is gone; the driver prints the copied-word count from the capture and the sentinel count |
| B5 (predicate-level K-mutants) | The image-level mutants are assembled/executed (not predicate flips), with the base mutant |
| B6 (the 31/31 audit) | The audit is cited only as a pin, never as vehicle evidence; the report says so |
| B7 (capture-word ambiguity) | The gate reads `RES_L1_POST` at `OUT+0x3C` and the PA-0x3C data word through distinct fields |
| B8 (the stub abort masking) | Mitigated: an abort leaves the sentinel; the driver reports NOTHING COPIED (ANOMALY) |
| B9 (the falsifier wording) | N/A; the new falsifiers are stated in §11 |

## 7. The exact round list (58 pairs, all `arg1 = 0x160`)

Rounds 1–57: `arg0 = 0x160 + k*0x160`, k = 0..56 — covering `[0x160, 0x4FC0)`.
Round 58: `arg0 = 0x4EA0` — the shifted full round covering `[0x4EA0, 0x5000)`
(a 0x120 overlap with round 57; no read past 0x5000). Union exactly
`[0x160, 0x5000)`.

```
01: (0x0160, 0x160)  02: (0x02c0, 0x160)  03: (0x0420, 0x160)  04: (0x0580, 0x160)
05: (0x06e0, 0x160)  06: (0x0840, 0x160)  07: (0x09a0, 0x160)  08: (0x0b00, 0x160)
09: (0x0c60, 0x160)  10: (0x0dc0, 0x160)  11: (0x0f20, 0x160)  12: (0x1080, 0x160)
13: (0x11e0, 0x160)  14: (0x1340, 0x160)  15: (0x14a0, 0x160)  16: (0x1600, 0x160)
17: (0x1760, 0x160)  18: (0x18c0, 0x160)  19: (0x1a20, 0x160)  20: (0x1b80, 0x160)
21: (0x1ce0, 0x160)  22: (0x1e40, 0x160)  23: (0x1fa0, 0x160)  24: (0x2100, 0x160)
25: (0x2260, 0x160)  26: (0x23c0, 0x160)  27: (0x2520, 0x160)  28: (0x2680, 0x160)
29: (0x27e0, 0x160)  30: (0x2940, 0x160)  31: (0x2aa0, 0x160)  32: (0x2c00, 0x160)
33: (0x2d60, 0x160)  34: (0x2ec0, 0x160)  35: (0x3020, 0x160)  36: (0x3180, 0x160)
37: (0x32e0, 0x160)  38: (0x3440, 0x160)  39: (0x35a0, 0x160)  40: (0x3700, 0x160)
41: (0x3860, 0x160)  42: (0x39c0, 0x160)  43: (0x3b20, 0x160)  44: (0x3c80, 0x160)
45: (0x3de0, 0x160)  46: (0x3f40, 0x160)  47: (0x40a0, 0x160)  48: (0x4200, 0x160)
49: (0x4360, 0x160)  50: (0x44c0, 0x160)  51: (0x4620, 0x160)  52: (0x4780, 0x160)
53: (0x48e0, 0x160)  54: (0x4a40, 0x160)  55: (0x4ba0, 0x160)  56: (0x4d00, 0x160)
57: (0x4e60, 0x160)  58: (0x4ea0, 0x160)
```

The plan's `(0x4FC0, 0x40)` short round is recorded and **excluded**: with the
fixed-0x160 image it would read `[0x4FC0,0x5120)` — past the declared scope.
The plan's note "the short `[0x4FA0,0x40)` round" is a slip for `0x4FC0`; the
mechanically derived residue start is `0x4FC0` (`0x160 + 57*0x160 = 0x4FC0`).
The plan's range start moves from `0xC60` to `0x160` because `[0x160,0xC60)` was
never really read (X113): the corrected sweep now covers it.

## 8. Pre-declared outcomes (the owner's list, restated for `[0x160,0x5000)`)

- **Valid A32 at the handler entries (`0x200..0x3B4`) and/or the service entries
  (`0x788`, `0xB24`, `0xB34`, `0x2700`, `0x2D18`, `0x31D8`, `0x4E34`)** ⇒ boot code
  is readable at runtime; record it; **no extension without the owner's go**.
- **Zeros with the sentinel overwritten** ⇒ the runtime PA-0 window holds no boot
  code there. (The sentinel distinguishes a real zero page from a failed copy: a
  round that copied nothing is NOTHING COPIED, an ANOMALY, and stops the sweep.)
- **Non-zero non-code** (repeating/open-bus-like) ⇒ INCONCLUSIVE; record and stop.
- **A refusal** ⇒ REFUSED (state `0xE0..0xE5`); stop.
- **A hang** ⇒ FAIL: battery out (volatile; this probe writes nothing persistent).
- **Stop at the first ANOMALY, refusal, NOTHING COPIED or non-PASS verdict. No
  blind retries.**
- Extending to `[0x5000,0x10000)` is a separate decision — not planned here.

## 9. Stored-byte proposal (for the owner's approval in the plan; NOT executed)

If the session returns boot code, those bytes are a firmware component under
AGENTS.md's extraction rule. Proposed:

- **Path** (git-ignored): `firmware/extracted/t326-pa0-readback-<YYYY-MM-DD>.bin`
  — the exact union `[0x160,0x5000)` (20,128 bytes = 0x4EA0), little-endian, the
  0x120 overlap written once (the two rounds must agree; a disagreement aborts the
  write and is recorded).
- **Provenance** (committed; no bytes): `research/disassembly/T-326-readback-provenance.json`
  with the PA range, the corrected image sha `80f4f0ac…`, the session date/id, the
  driver/tool shas, the **58 `(arg0, arg1)` pairs with per-round `state`, `count`,
  `RES_SUM`, `RES_L1_POST` and the sentinel-match count**, the overlap-agreement
  result, the file size (20,128) and the file's SHA-256.
- **The raw ASCII capture** (which contains the bytes) goes to the same git-ignored
  tree: `firmware/extracted/t326-pa0-tail-<date>.txt` (the driver already writes
  there; gate J16). Only its SHA-256 goes into the provenance.
- **Commit** only the report, the provenance JSON and the hashes — **never the
  bytes**. The extraction itself needs the owner's explicit approval of the input
  (the live capture), the output path and the scope.

## 10. The proposed tool edit (for the lead; NOT applied)

The driver works **without** a tool edit: it installs the corrected image
in-process (`t326_m4c2_image.install(mod)`: `use_m4c_image()` then the
words/len/sha override), and the mode-4 sweep semantics key on the unchanged
`M4CREAD`. What is missing is the image as a **first-class pinned tool mode** with
its own `_check_image_memread` coverage. The proposed edit (to be applied as its
own lead-approved change, because it changes the tool pin and the whole pin chain):

```python
# --- T-326 corrected m4c2 image (SELECTABLE, NOT the default) ----------------
# The X113/XHF-550 fix: the copy end lives only in r3 (recomputed at the loop
# setup, never reloaded); the checksum lives only in r12; the bound refusal stores
# its own code 0xE0 (D5); arg1 is a FIXED 0x160 and is never read.  105 words /
# 420 B, pool 7.  The pinned m4c (76a9fef7...) stays unchanged as the control.
M4C2READ = False
MR4C2_IMAGE_WORDS = [
    0xE59FC180, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F216C, 0xE1530002, 0x1A000053, 0xE10F2000, 0xE58C2038, 0xF10C00C0,
    0xE59C0004, 0xE59C1008, 0xE3A020E0, 0xE3500004, 0x1A000048, 0xE3A00801,
    0xE2813E16, 0xE1530000, 0x8A000044, 0xEE122F10, 0xE59F3130, 0xE1520003,
    0x13A020E2, 0x1A00003F, 0xEE122F50, 0xE3520021, 0x13A020E2, 0x1A00003B,
    0xEE132F10, 0xE3520001, 0x13A020E2, 0x1A000037, 0xE59F1104, 0xE3052615,
    0xE3A00010, 0xE4913004, 0xE1530002, 0x13A020E4, 0x1A000030, 0xE2500001,
    0x1AFFFFF9, 0xE59F30E4, 0xE5932000, 0xE58C2034, 0xE3520000, 0x13A020E3,
    0x1A000028, 0xE59F20D0, 0xE5832000, 0xEE073F3B, 0xF57FF04F, 0xE3A00000,
    0xEE080F37, 0xF57FF04F, 0xF57FF06F, 0xE28C0040, 0xE59C1008, 0xE2813E16,
    0xE3A0C000, 0xE1510003, 0x2A000003, 0xE4912004, 0xE4802004, 0xE08CC002,
    0xEAFFFFF9, 0xE1A0200C, 0xE59FC070, 0xE58C202C, 0xE3A00058, 0xE58C0028,
    0xE59F2078, 0xE58C2030, 0xE3A02001, 0xE58C2024, 0xE59F3060, 0xE3A02000,
    0xE5832000, 0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37, 0xF57FF04F,
    0xF57FF06F, 0xE5932000, 0xE58C203C, 0xE3520000, 0x13A020E5, 0x0A000000,
    0xE58C2024, 0xE59C2038, 0xE121F002, 0xE59C0018, 0xE59C101C, 0xE59FF000,
    0xE320F000, 0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x3F00404A, 0x3F006000,
    0x3F004000, 0x3F006001, 0x52454144,
]
MR4C2_IMAGE_LEN = 420
MR4C2_IMAGE_SHA256 = "80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db"

def use_m4c2_image() -> None:
    """T-326: install the corrected m4c2 (the X113 fix; fixed 0x160; D5)."""
    global M4C2READ, MR_IMAGE_WORDS, MR_IMAGE_LEN, MR_IMAGE_SHA256, MR_MAX_ENTRIES
    global M2SREAD, MR_POOL_WORDS, M4READ, M2READ, M2WREAD, M4CREAD, M4IREAD
    M4C2READ = True
    M2SREAD = M4READ = M2READ = M2WREAD = M4CREAD = M4IREAD = False
    global MR_IMAGE_SPAN, MR_IMAGE_BLOCKS
    MR_IMAGE_SPAN = MR_CODE_SPAN
    MR_IMAGE_BLOCKS = MR_CODE_SPAN // 16
    MR_IMAGE_WORDS = list(MR4C2_IMAGE_WORDS)
    MR_IMAGE_LEN = MR4C2_IMAGE_LEN
    MR_IMAGE_SHA256 = MR4C2_IMAGE_SHA256
    MR_MAX_ENTRIES = 0
    MR_POOL_WORDS = 7
```

Plus four small edits: (1) `memread_sweep`: key the mode-4 checks on
`(M4READ or M4CREAD or M4IREAD or M4C2READ)`; (2) `_check_image_memread`: add an
`if M4C2READ:` block pinning `len==420`, `MR_POOL_WORDS==7`,
`W[14]==0xE3A020E0`, `W[17]==0xE3A00801`, `W[18]==0xE2813E16`, `W[20]==0x8A000044`,
`W[61]==0xE1510003`, `W[65]==0xE08CC002`, `W[66]==0xEAFFFFF9`, the absence of any
`[r12,#0xC]`/`[r12,#0x3C]` load, and the tail/pool contract; (3) add
`M4C2READ = False` to every other `use_*` selector's exclusivity block (and to the
`global` lists); (4) the `preflight_images` ABI skip is unchanged (pool 7).

**Pin-chain consequence (do not apply casually):** the tool sha changes, so
`tests/t306-driver-safety.py`'s PINS, the t289 builder's `TOOL_SHA256`, the T-313
references, this gate's A3 and the t325/t324 historical pins must be re-baselined
in the same approved change, and the gates re-run. Until then the driver's
in-process install is the operative path and the unmodified tool is pinned.

## 11. Self-check (the required five) and the re-pin table

1. **Bytes/operands/ranges.** Every instruction was hand-decoded, re-decoded by
   the t289 decoder and by capstone, and assembled by two encoders to identical
   bytes; branch/literal targets recompute mechanically (gate B12/B23/B25/B26/B27);
   word indices, `A`, and the end-exclusive ranges are exact; all shas are
   re-hashed fail-closed. The canonical arg1-load mask was initially wrong
   (`0x0C100000`) and would have made B3/B4 vacuous — caught by a positive control
   against the broken m4c's w14 and fixed **before** sealing.
2. **Branch target/CFG.** `w8`→`exit` (the `n==2` exit, before the mask), the
   bound `bhi`→`store`, the loop `bhs`→`rdone`, the back-branch→the loop head, the
   refusals→`store`→`restore`: all recomputed from the branch fields and exercised
   by execution; the `n==2` path raises no CP15/barrier event (gate E2).
3. **Value/length flow.** Source = `arg0` (reloaded at the loop setup); end =
   `arg0 + 0x160` (recomputed; `r3`); dest = `OUT+0x40`; count = 88; the checksum
   is over the copied words. The only runtime value the payload consumes is the
   host's `arg0` (bounded); there is no pointer slot and no runtime target gap.
4. **Alternative interpretation.** "The copy depends on PA `0x3C`" is refuted by
   F11 (PA `0x3C = 0x5000` changes nothing) and by the loop bytes (no `[r12,#k]`
   load); "arg1 selects the length" is refuted by F12 (three arg1 values, the same
   88 words) and by the absence of any `[r12,#0xC]` load; "the mutants fail only
   because of the abort" is answered by the destination-write count (0 for the
   reload mutant, 89 for the end-corruption mutant).
5. **Label/stop.** The emulator-only deliverable is **PASS**; the live session is
   **NOT READY for the go** — it is prepared, but the independent validation and
   the owner's approval (`SESSION_APPROVED`) are outstanding. No gate was made
   green by weakening it; the vacuous checks found pre-seal (the wrong arg1 mask,
   which made B3/B4 blind, and the E2 tautology) were fixed.

**Re-pin table**

| Artifact | SHA-256 | Pinned by |
|---|---|---|
| `scripts/disassembly/t323_pa0_tail_probe.py` | `725a779c24cf6b58aa0fa2857bed64b4ee9875ea5aeaf1e366405d730d72f038` | gate A1 (hard) |
| `scripts/disassembly/t326_m4c2_image.py` | `47f8661007541a8c9bdd9b60a46ee34bac71fae4a0aca3aaddc7da60bcc5aad8` | gate A2 (hard) |
| the corrected image | `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db` | gate B0; the builder; the driver's preflight |
| `scripts/disassembly/t326_pa0_tail_gates2.py` | `8c3e95182aec27c53c32658782a77c3bc00803f3521c7252af0077fbea0b5112` | printed by the gate; this report |
| this report | printed by the gate at run time | gate output |
| `tools/h12/sidc-payload.py` | `5cc2c9b5…` (unchanged) | gate A3; the t306 PINS |
| the broken m4c | `76a9fef7…` (unchanged) | gate A7/A9; the driver's negative control; `t289c-m4c-image-audit.py` |
| the plan | `b692ffc8…` (unchanged; lead-owned) | gate A5 (recorded) |
| `t289_cprime_image.py` | `4f78e3ce…` (unchanged) | gate A4 |

The gate hard-pins the driver and the builder; the driver reads and prints the
builder/gate/report shas at run time; the report records them. No existing file
pins a sha that this task supersedes: `t323_pa0_tail_probe.py` is the T-324
driver's successor (the T-324 gate and the T-325 suite pin the **old** sha and
are historical).

## 12. Failures, dead ends and scoped negatives

- **The first-cut canonical mask** (`0x0C100000`) was wrong; the arg1-read checks
  were vacuous and the `arg1-read` mutant did not bite. Fixed pre-seal (the mask is
  `0x0C000000` + L=1 + `rn=12` + offset `0xC`), with a positive control against the
  broken image's w14. Disclosed for the validator.
- **The first `canary_case` kept `page[0x3C] = 0xB0B0003C`** (setdefault), so the
  reload mutant over-read and the end-corruption mutant over-copied; with the
  measured `PA 0x3C = 0` the reload mutant copies 0 (the real X113 behaviour). The
  end-corruption mutant still over-copies (the honest failure shape).
- **"arg1 is never read"** is scoped to the corrected image's 105 words and an A32
  (ARM-state) decode; it does not cover another image, Thumb, self-modifying code
  or a loader that patches the args.
- **The wrap edge** (`arg0 > 0xFFFFFE9F`) is a residual image-level edge,
  unreachable on the fixed grid; the driver separately bounds `arg0+arg1`.
- **The alignment precondition**: the image does not check that `arg0` is
  word-aligned; the driver's `check_chunks` does. A misaligned live request is not
  possible through this driver.
- **The emulator models** the measured machine (TTBR0/TTBCR/DACR, the `0x5615`
  L2, the DSB-ordered walk, the TLB); it does not model USB timing, cache-line
  behaviour beyond the walk shadow, or a live fault. The **PA-0 content beyond
  `0x160` remains unmeasured** until the session; nothing here asserts any PA-0
  content beyond the sound round-1 window.
- **`--run` is deliberately not available**: the corrected vehicle passes the
  adequacy gate, so the earlier adequacy refusal no longer blocks the run; the new
  `SESSION_APPROVED = False` gate keeps `--run` fail-closed (rc 2, no USB) until
  the lead sets it after the plan update + the independent validation + the
  owner's go.
- **Not done here (lead/owner):** the plan's §5/§8 update, the Linear records,
  the storage approval, the tool edit + pin-chain re-baseline.

## 13. The single best next step

**The independent validation (the T-325 validator role), emulator-only, one
validator:** re-derive the corrected image's bytes from the program, re-run the
builder's self-check, the 58-request S4 sweep, the refusal set, the canary (with
the two X113-reintroduction mutants failing and the pinned image failing), the ABI
and F107 gates, and the `--run` fail-closed path on its own tooling; then the lead
records the plan update (§7/§8), obtains the owner's decision on the storage
proposal (§9) and the tool edit (§10), and only then sets `SESSION_APPROVED` for a
separately approved live session.

## 14. Reproducibility

```sh
python3 -I scripts/disassembly/t326_m4c2_image.py        # 21/21, exit 0
python3 -I scripts/disassembly/t326_pa0_tail_gates2.py   # 159 checks, 0 FAIL, exit 0
python3 -I scripts/disassembly/t323_pa0_tail_probe.py --plan   # 14,793 commands, exit 0
python3 -I scripts/disassembly/t323_pa0_tail_probe.py --run --i-understand-this-is-owner-gated  # rc 2, no USB
python3 -I scripts/disassembly/t323_pa0_tail_probe.py --run   # rc 2
python3 -I tests/t306-driver-safety.py            # 145/145, exit 0
python3 -I tests/t306-mutation-controls.py        # 20/20, exit 0
python3 -I tests/t300-abi-gates.py                # 13/13, exit 0
python3 -I tests/t289c-m4c-image-audit.py         # 31/31, exit 0
```

- Gate output: the gate prints the report's sha, so its own output sha and the
  `--plan` stdout sha are functions of the report's final bytes (self-referential
  by construction). The determinism requirement met here is that two consecutive
  runs of the **same tree** are byte-identical (verified at the final tree); the
  lead's re-run after the commit prints the committed report's sha and is the
  authoritative recorded output.
- Builder self-check output sha `c637c683b480f99d2cf31b863ed1c3dbc34f278a29f8642ebff0c0c0ac868621`
  (twice).
- Command-tuple trace sha (report-independent):
  `eb74beb52a5bfa1dc8eeeb039f825ebe60d73648bffde20584e89351eecbe09d`.
