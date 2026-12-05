# T-324 — the PA-0 tail driver delta (investigator report)

> **STATUS: INVESTIGATOR EVIDENCE, pending the T-325 independent validation.** No session was
> run; nothing was sent to the camera; no USB device was opened; the m4c image was not changed.
> **READY/BLOCKED: BLOCKED for the owner's go.** The T-323 plan's premise — that the unchanged
> m4c image reads the host-chosen `[arg0, arg0+len)` — does not hold in the image bytes. The
> pinned image copies **0 words** for every request. Fixing that needs an image change, which is
> outside this task's authority (the standing "STOP and report if an image change is needed").
> The host-side driver delta, its safety gates and its dry-run are complete and green; the
> vehicle-adequacy gate is the single RED check (by design).

Task: **T-324 (XHF-548)**, the owner's items 1–3 plus the re-pin. Plan: T-323 (XHF-547),
`research/plans/2026-12-04-pa0-tail-probe-plan.md` @ `a39dd5f` (file sha
`85d771bf…767f8f`). Vehicle: the m4c continuation image, **unchanged**, 428 B,
`76a9fef7…f6c72` (`use_m4c_image` in `tools/h12/sidc-payload.py`). Reference implementations:
`scripts/disassembly/t300_strap_read_session.py` @ `976495ba…` (the T-313 C-3/C-4 plumbing) and
`scripts/disassembly/t289c_rounds.py` @ `872e8b93…` (the `--plan`/`--run` conventions).

## 0. Headline

The plan's bound (`start + len <= 0x10000`) is not what the image implements. The image adds a
**fixed 0x160** to `arg0` and never consults `arg1`; and the read loop reloads the copy end from
`[r12,#0x3C]` **after** `r12` is zeroed for the checksum, so it reads **VA 0x3C** (runtime 0)
and exits on the first comparison. Every round copies zero words; the tool's own sweep still
labels it PASS (count 88, sum 0, magic READ, L1[0] restored). A nonzero-PA canary is not copied.
The plan's `[0xC60,0x5000)` read is not realizable with this image; the plan's short round
(`arg0=0x4FC0, arg1=0x40`) is not an operation the image has.

## 1. Provenance

| Item | Value |
|---|---|
| Plan | `research/plans/2026-12-04-pa0-tail-probe-plan.md` @ `a39dd5f`, sha `85d771bff0b19d0f1619b32d2ae2506190bcafb77bb5bd2efccb2bb532767f8f` |
| Tool | `tools/h12/sidc-payload.py`, sha `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` (the T-313 pin; unchanged) |
| Image | `MR4C_IMAGE_WORDS`, 107 words / 428 B, sha `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72` (unchanged) |
| Entry / placement | layout B, `MR_A_VA = 0x40E4EF10` (image word 0), `OUT = 0x40E4EB00` |
| Round-1 capture (PA-0 prefix) | `research/captures/cprime-round1-capture-2026-12-02.txt`, sha `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` |
| Driver (new) | `scripts/disassembly/t323_pa0_tail_probe.py`, sha `03eeeb382e10d8c85a3a93d283c25ec0eae309d23d3035600ce178bd88fe5553` |
| Gate (new) | `scripts/disassembly/t324_pa0_tail_gates.py`, sha `694c1313b78974cfe7d6cabf58c843477af16cf87e1e2c3e1ee488f6b58275af` |
| Report | this file (sha printed by the gate at run time) |

Source byte ranges here are **image word indices** into `MR4C_IMAGE_WORDS` (word *i* is at
`MR_A_VA + 4*i`), and PA/VA ranges are end-exclusive. The image is never imported as a flat
firmware image; only the pinned 107-word program is executed, in the S4 model.

## 2. The short-round resolution (item 2) — from the bytes

### 2.1 The bound is a fixed 0x160; arg1 is unused (claim C1)

The request block is at `OUT`; `mode=+0x04`, `arg0=+0x08`, `arg1=+0x0C` (`MR_REQ_*_OFF`). The
head loads `r1 = arg0` (w13) and `r2 = arg1` (w14), checks `mode == 4`, and then:

```
w13  E59C1008  ldr  r1, [r12, #8]     ; arg0 (the start)
w14  E59C200C  ldr  r2, [r12, #0x0C]  ; arg1 -- loaded once, then discarded
w15  E3500004  cmp  r0, #4            ; mode
w16  13A020E0  movne r2, #0xE0
w17  1A000049  bne  0x40E4F080        ; store
w18  E3A00801  mov  r0, #0x10000
w19  E2813E16  add  r3, r1, #0x160    ; end = arg0 + 0x160  (FIXED, not arg1)
w20  E1530000  cmp  r3, r0
w21  8A000045  bhi  0x40E4F080        ; refuse (but see C8: r2 is NOT set to 0xE0)
w22  E58C303C  str  r3, [r12, #0x3C]  ; stash the end at OUT+0x3C
```

`arg1` has no other read anywhere in the 107 words: the only `ldr` from `[r12,#0xC]` is w14, and
the next write to `r2` is w16 (`movne r2,#0xE0`). So the bound is **`arg0 + 0x160 <= 0x10000`**:
it accepts `arg0 = 0x4FC0` (0x4FC0 + 0x160 = 0x5120 ≤ 0x10000) and refuses `arg0 > 0xFEA0`. A
`len=0x40` request at `0x4FC0` is **accepted by the bound but selects nothing**: the only length
the image can read is 0x160 (if it read at all — see 2.2).

### 2.2 The copy end is read from VA 0x3C, not the stash (claims C2–C4)

```
w60  E28C0040  add  r0, r12, #0x40    ; dest = OUT+0x40
w61  E59C1008  ldr  r1, [r12, #8]     ; src = arg0
w62  E3A0C000  mov  r12, #0          ; checksum accumulator = 0 (r12 was the block)
w63  E59C203C  ldr  r2, [r12, #0x3C]  ; <-- reads VA 0x3C, NOT OUT+0x3C
w64  E1510002  cmp  r1, r2
w65  2A000003  bhs  0x40E4F028
w66  E4912004  ldr  r2, [r1], #4
w67  E4802004  str  r2, [r0], #4
w68  E08CC002  add  r12, r12, r2      ; checksum lives in r12
w69  EAFFFFF8  b    0x40E4F00C        ; back to w63
```

The stash went to `OUT+0x3C = 0x40E4EB3C`; the loop load is `[r12,#0x3C]` with `r12 = 0`, i.e.
address **0x3C**. The live round-1 capture (the sound base mode-4 image, `use_m4_image`) shows
the runtime PA-0 window is the ~0x2C-byte vector table then zeros; in particular **PA 0x3C = 0**
(the capture word at `0x40E4EB40 + 0x3C`). So `r2 = 0` at w64, `arg0 >= 0` takes `bhs`, and the
loop copies **0 words** for every `arg0`.

Even if PA 0x3C were nonzero, the loop could not copy two words: w68 writes `r12` (the checksum),
so the next w63 reload dereferences a `r12` that is no longer the block. The emulation with
`page0[0x3C] = 0x5000` reads one word at the source and then aborts at PA 0x503C.

Evidence check: the same mnemonics assembled with clang (`--target=arm-none-eabi`) produce
`E3A00801 E2813E16 E1530000 8A… E58C303C E3A0C000 E59C203C E1510002 2A… E4912004 E08CC002`,
byte-identical to the image words above; capstone 5.0.7 and a hand decode agree. The tool's own
`_check_image_memread` pins `W[63]==0xE59C203C` and `W[64]==0xE1510002` as "the m4c loop head",
so this is the project's own recorded encoding, not a re-interpretation.

### 2.3 Emulation (the S4 model of `t289_cprime_image.py`, the real image words)

| Request | Result |
|---|---|
| `(0x4FC0, 0x40)` | bound accepted, RES_STATE=1, RES_COUNT=88, RES_SUM=0, 183 steps, **0 of 88 data words copied** |
| `(0xFEA0, 0x160)` | bound accepted (the last full chunk), 0 data words copied |
| `(0xFF00, 0x160)` | refused (0xFF00+0x160 = 0x10060 > 0x10000), no map |
| `(0x4FC0, 0x40)`, PA 0x3C = 0x5000 | the loop follows PA 0x3C: abort at PA 0x503C |
| `n == 2` (counter = SEED+1) | 12 steps, no CP15, no L1/L2 write; only the save/counter slots |

**Resolution: the "accepts 0x40" branch is false in the only sense that matters.** The image has
no 0x40 read; it has no working 0x160 read either. The plan's round 50 must be dropped. For a
corrected image that keeps the native fixed 0x160 read, the way to end exactly at 0x5000 without
over-reading is a **shifted final full round at `0x4EA0` (`[0x4EA0,0x5000)`, a 0x120 overlap with
round 49)**; the alternative is 49 rounds and the 0x40 residue unread. The plan's example
`[0x4E60,0x5000)` with `arg1=0x1A0` is not supported by these bytes (arg1 is ignored). The
driver implements 49 full rounds + the shifted final (see §5); the lead updates plan §5.

## 3. The gate results (item 3) — `scripts/disassembly/t324_pa0_tail_gates.py`

Run: `python3 -I scripts/disassembly/t324_pa0_tail_gates.py`. **84 checks, 83 ok, 1 FAIL**
(the FAIL is G1, the vehicle-adequacy blocker); exit 1; two consecutive runs byte-identical.

| Section | Checks | Result |
|---|---|---|
| A pins (driver sha, tool sha, plan) | 3 | 3/3 |
| B short-round static facts (w13/w14/w18–w22/w61–w69, branch targets, capture) | 19 | 19/19 |
| C S4 emulation of all 50 requests (fields, L1[0] restored, in-window writes, tool PASS) | 3 | 3/3 (C1 50/50 rounds) |
| D refusals: L1[0]!=0→0xE3, L2 mismatch→0xE4, TTBR0→0xE2, mode→0xE0; the bound refusal stores arg1 | 5 | 5/5 (D5 records the defect) |
| E n==2 no-op (12 steps, no MMU) | 1 | 1/1 |
| F short-round proof: accepted-but-ignored, canary not copied, 0xFF00 refused, end=PA 0x3C, grid coverage | 7 | 7/7 |
| G **vehicle adequacy (nonzero PA-0 canary)** | 1 | **0/1 — THE BLOCKER** |
| H ABI: `abi_gate_current()`, `t300-abi-gates.py` (13/13), `t289c-m4c-image-audit.py` (31/31) | 3 | 3/3 |
| I `t306-driver-safety.py` (full: 145/145, 27,090 runs), `t306-mutation-controls.py` (20/20 bite) | 2 | 2/2 |
| J dry-run: guard behaviour, 50 rounds, two byte-identical traces, 12,753 commands, allowed ops | 14 | 14/14 |
| K Failure-F107 read-mutants | 26 | 26/26 (12/12 mutants bite) |

Notes:

- **C1/C2:** every one of the 50 requests has RES_STATE=1, RES_COUNT=88, RES_MAGIC=`READ`,
  RES_OBS_L1=0, CPSR=`0x6000001F`, RES_L1_POST=0, two L1[0] writes (map + unmap), L1[0]=0 at the
  end, and every write inside `{L1[0], OUT+0x18..0x3C}`. The tool's `memread_sweep` labels all 50
  **PASS** — the tool cannot distinguish "88 zero words copied" from "88 zero words not copied".
- **D5 (secondary defect):** the bound refusal (`w21 → w92`) stores `r2`, which still holds
  `arg1` (0x160) on that path; it does not set `0xE0`. The tool's `REFUSED` set is
  `{0xE0..0xE5}`, so an out-of-bounds request would be labelled ANOMALY, not REFUSED. It still
  stops the sweep; it is a scenario/attribution defect, not a safety defect.
- **F5:** with `PA 0x3C = 0x5000` the loop reads from the source, then follows the corrupted
  `r12` and aborts at PA 0x503C — direct evidence that the end is PA 0x3C and that a reorder
  alone is not a fix.
- **J0a–J0d:** the ported `.brn` guard passes a clean card, refuses a card with `UPDATE.BRN`,
  and the C-3 re-guard refuses after a mid-session reconnect when a `.brn` object appears.
- **J2/J8:** the command-tuple trace sha is `c54c900d…`; the driver's `--plan` output is
  byte-identical across two processes; 50 rounds, 12,753 PTP commands, only
  `{0x1002,0x1014,0x1027,0x1007,0x1008,0x1009}`.
- **K:** each gate is re-run with its READ moved (index/field/address) and the check flips; where
  a fault is injected the mutant misses it. The 12: m4c sha, the bound word, arg1-unused, the
  loop-end order, the L1 refusal, the L2 table, the restore verify, the write set, the `.brn`
  needle, the grid end, the trace determinism, the ABI list.

## 4. The dry-run command program (item 3, last bullet)

`python3 -I scripts/disassembly/t323_pa0_tail_probe.py --plan` prints, in order, the `.brn` guard
(one `0x1007` + one `0x1008` per handle) and then every command of every round, produced by
running the **same session body** against a recorded no-USB stub (`StubIO`) whose JPG `0x1008`
executes the real image words on the S4 model. The per-round program is fixed:

```
0x1027 rd 0x123A                                  P0 free head
0x1027 rd 0x124A x2                               baseline stability
0x1027 rd OUT+0x00..(26 blocks) x2                request-region stability
0x1007 (handles); 0x1008 per handle until JPG     P0b
0x1027 wr image[27 blocks]; rd image[27]           P1 install + verify
0x1027 wr request[26]; rd request[26]              pre-state + verify
0x1027 rd/wr/rd 0x124A (merged gadget)             arm
0x1008 chosen                                      gadget trigger
0x1027 rd 0x124A; rd OUT[26]                       the pre-state must not move
0x1027 rd/wr/rd 0x124A (MR_A_VA)                   arm the payload
0x1008 chosen                                      payload trigger (two invocations)
0x1027 rd OUT[26]; rd 0xC16                        capture + state
0x1027 rd 0x124A; wr k1 worker; rd 0x124A          restore + verify
0x1027 rd OUT[26]                                  the driver read-back
```

Full list: 12,753 commands, 50 rounds; the trace is byte-identical across two runs (gate J2/J3),
and the driver's `--plan` output is byte-identical across two processes (J8). The plan document's
per-round contract (P0 free head, `n==2`, restore+verify, no blind retries) is what the trace
shows; the only deviation is §2's final round (0x4EA0/0x160 instead of the unrealizable
0x4FC0/0x40).

## 5. The final round list (50 pairs, all `arg1 = 0x160`)

Rounds 1–49: `(0xC60 + k*0x160, 0x160)`, k = 0..48 — the exact list is
`0xC60, 0xDC0, 0xF20, 0x1080, 0x11E0, 0x1340, 0x14A0, 0x1600, 0x1760, 0x18C0, 0x1A20, 0x1B80,
0x1CE0, 0x1E40, 0x1FA0, 0x2100, 0x2260, 0x23C0, 0x2520, 0x2680, 0x27E0, 0x2940, 0x2AA0, 0x2C00,
0x2D60, 0x2EC0, 0x3020, 0x3180, 0x32E0, 0x3440, 0x35A0, 0x3700, 0x3860, 0x39C0, 0x3B20, 0x3C80,
0x3DE0, 0x3F40, 0x40A0, 0x4200, 0x4360, 0x44C0, 0x4620, 0x4780, 0x48E0, 0x4A40, 0x4BA0, 0x4D00,
0x4E60`; round 50 is `0x4EA0`. Union `[0xC60,0x5000)`, overlap `[0x4EA0,0x4FC0)` (0x120), no
read past 0x5000. The plan's `(0x4FC0, 0x40)` is recorded in the driver as `PLAN_SHORT_ROUND` and
is excluded (not implementable). **All of the above is contingent on a corrected image; the
pinned image reads nothing (G1).**

## 6. Re-pin table

| Artifact | SHA-256 | Recorded/pinned at |
|---|---|---|
| `scripts/disassembly/t323_pa0_tail_probe.py` | `03eeeb382e10d8c85a3a93d283c25ec0eae309d23d3035600ce178bd88fe5553` | gate `DRIVER_SHA256` (hard, A1); this report |
| `scripts/disassembly/t324_pa0_tail_gates.py` | `694c1313b78974cfe7d6cabf58c843477af16cf87e1e2c3e1ee488f6b58275af` | this report; printed by the gate |
| this report | printed by the gate; read by the driver (`COMPANION_FILES`) | gate output |
| `tools/h12/sidc-payload.py` | `5cc2c9b5…e2dc3` (unchanged) | gate A2; `t289_cprime_image.py`; `t306` PINS |
| the m4c image | `76a9fef7…f6c72` (unchanged) | tool constant; gate B1/G1; `t289c-m4c-image-audit.py` |
| the plan | `85d771bf…767f8f` | gate A3 (recorded) |
| the round-1 capture | `7ab1fc43…87efd` | gate B10 (recorded) |

Pin direction (no cycle): the gate hard-pins the driver; the driver reads and prints the gate and
report SHAs at run time; the report records both. **No existing file pins a driver SHA that this
delta supersedes** — `t323_pa0_tail_probe.py` is new, and `t289c_rounds.py` (sha `872e8b93…`) is
neither edited nor replaced on disk. Two `tests/` notes for the lead (not edited here):
(i) `tests/t306-driver-safety.py` tests the tool + `t294` + `t300`, not the new driver, so the new
driver is outside that property suite; (ii) the gate is not in any CI entry point. Both are
lead-owned `tests/` decisions.

## 7. Vehicle invariants

- **The m4c image is unchanged, asserted:** the tool constant and the bytes re-hash to
  `76a9fef7…` in the driver preflight and in gate B1; the driver only reads
  `MR4C_IMAGE_WORDS`; no image word is written anywhere.
- The tool file is unchanged (`5cc2c9b5…`); the driver delta is host-side only.
- `--run` refuses **before** `_load_writer`/`Link` when the vehicle is inadequate; with the owner
  flag it still returns rc 2. Without the flag it returns rc 2 at the argument gate.
- The plan mode and the gate open no USB: `--plan` and the gate use `StubIO` only; the real
  `_load_writer` is reached only after the adequacy gate passes (it never does on this image).

## 8. Scoped negatives and blind spots

- "arg1 is never consulted" is scoped to the 107 m4c words and an A32 (ARM-state) decode; it does
  not cover a different image, Thumb, self-modifying code, or a loader that patches the args.
- "Every round copies 0 words" depends on the runtime **PA 0x3C = 0** measured on 2026-12-02. The
  bound/arg1 finding is independent of that value; if PA 0x3C differed at session time, the loop
  would read to it (and abort after one word via the `r12` corruption) — gate F5.
- The claim that the loop cannot run two iterations is from the emulator plus the byte-level
  `r12` dependency (w68 writes `r12`; w63 reads `[r12]`); it is not a live observation.
- **Retroactive scope note (for the lead; no canonical change made here):** rounds 2–9 of T-289c
  (the continuation and the service region, `use_m4c_image`) used this image, so their all-zero
  captures are the host pre-state, not PA-0 content. The *mechanism* records (L1[0] restore,
  n==2, free head) stand; the *content* statement "[0x160,0xC60) all zero" is not established by
  those captures (it may still be true). The round-1 capture used the base mode-4 image
  (`use_m4_image`, a `cmp r1,#0x160` loop) and is sound.
- The t306 mutation-controls raw output embeds its own scratch temp path, so the raw text is not
  byte-identical across runs; the gate parses the stable counts (20/20) and its own output is
  byte-identical twice. The t306 suite's full output is stable (145/145, 27,090 runs).
- The gate does not run the driver's live path (impossible offline); the stub models the camera's
  command surface, not USB timing/faults. That coverage is the t306 suite's, and it does not
  include this driver.
- **Falsifiers.** C1 falls if any instruction reads `[r12,#0xC]` (arg1) after w14, or if
  `r3 = arg0 + 0x160` is not the compared value. C2 falls if, on the executed path, r12 is not 0
  at the first w63 (it is zeroed at w62, the only fall-through) or if the stash target were
  0x40E4EB00+0x3C = 0x3C (it is not). C3 falls if the runtime PA 0x3C is nonzero (capture word
  `0x40E4EB7C`). Any of these would reopen the vehicle; none was found.

## 9. Self-check (the required five)

1. **Bytes/operands/ranges.** The decisive words (w13/w14/w18–w22/w61–w69) are reproduced by
   capstone, by clang assembly of the same mnemonics, and by hand; word indices, `MR_A_VA`, and
   the end-exclusive `[0xC60,0x5000)` ranges are exact; the image hash is re-derived.
2. **Branch target/CFG.** `w21` targets `0x40E4F080` (w92) and `w69` targets w63 (the loop head),
   recomputed from the branch fields; the loop is w63–w69; refusals skip the map.
3. **Value/length flow.** Source cursor = `arg0` (w61); end = `*(VA 0x3C)` (w63 with `r12=0`);
   dest = `OUT+0x40`; count = fixed 0x58; there is no pointer slot and no runtime target gap in
   this payload — the only runtime value is PA 0x3C, named from the capture.
4. **Alternative interpretation.** "PA 0x3C happens to equal `arg0+0x160`" is refuted by the
   captured value 0; and even then the `r12` checksum would abort the loop after one word (F5).
5. **Label/stop.** The safety gates PASS; the vehicle-adequacy gate is a demonstrated FAIL, so the
   session is **BLOCKED**, not PASS. Stop condition (a) — an image change is needed — fits.

## 10. The single best next step

**Emulator-only, no camera:** take a candidate corrected m4c (the end must not live in the
checksum register `r12`; the length must be either the fixed 0x160 or an honoured `arg1`) and run
it through the T-324 canary (`vehicle_adequacy`) plus the 50-request S4 suite **before** any
re-pin. The pass condition is exact: a 4-word canary at `[0xC60,0xC70)` appears at `OUT+0x40`, the
copy stops at `arg0+0x160`, and `L1[0]` is restored on every path. If no bounded correction fits
the 27-block span, the lead's fallback is to drop the tail probe or change the vehicle; the plan's
`[0x4FC0,0x40)` round cannot be salvaged. The lead also needs to (i) update plan §5 to the §5
grid, and (ii) decide whether the T-289c continuation content (and the T-323 premise) warrants a
Failure record — both are lead/owner actions, not this task's.
