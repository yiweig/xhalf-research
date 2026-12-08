# T-361 — silent discriminating rounds package (XHF-594)

**Status: ARTIFACTS ONLY — no camera, no live work.** Two rounds per the
T-360 integration prediction table (XHF-593): S1-long first, W-target
second (only if S1-long verdict allows — lead sequences). Each round:
install → **host silence** (no USB traffic) → 10-minute owner watch with
start time noted → one liveness read.

**Packages:**
- **S1-long:** stage-1 build **unchanged** (`8bc80235…`) + driver mode
  `s1long` in `scripts/disassembly/t361_silent_rounds.py`.
- **W-target:** NEW build `build/payloads/t361_install_wtarget.bin`
  (368 B, SHA `864df2c8b073161672ea5df6f43eeeb5c84e6e5ed1ec4fbbe55263dfc3960f26`)
  + driver mode `wtarget`. Trampoline `69d9ea0e…` + buffer `ae7e0344…`
  unchanged (pinned by driver).
- **Go strings:** `OWNER-GO-T361-S1LONG` / `OWNER-GO-T361-WTARGET`
  (wrong/missing-go refusal verified rc 2; driver self-test 9/9, both
  dry-runs clean).

## W-target address + citation

**`0x40E4EC2C`** = buffer record 11 W5 (`BUF+300`, window off `0xD2A`),
in the output span `[0xBFE,0xD9E)`. Citation: the output span is the
T-245 cited known-free span, host-written as buffer prestate for this
round; the round's own verification reads only status (`BUF+12`),
counter (`BUF+16`) and the hook slot — **never record 11**; the payload
reads/writes only status/counter/sinks/hook — **never record 11**;
handler never runs (no sink patched, trampolines unreferenced).
Record 11 W5 is therefore truly unused in this round. **Deviation
noted:** Linear said "table-entry change only" — the verify and patch
loops share the sink table, so retargeting table entry 0 would break
the verify loop (it would read the window word instead of the sink).
The W-target patch loop instead loads the literal `0x40E4EC2C` for its
single iteration (one instruction differs from stage 2); the verify
loop is untouched (reads the real sink addresses — harmless reads).
Value stored is the **identical word** `0xE92D4070` (stub displaced
copy, 357a form), never a branch word; sink #0 stays stock.

## Gates — ALL PASS (`scripts/patches/t361_gates.py`, 129 checks)

Full T-354 set re-run (trampoline/bounded/full/slot/hot gates unchanged —
trampoline artifacts byte-identical) + W-target emulation: **exactly
the retargeted store executed, DCCMVAU on the retargeted line, ZERO
sink words changed (all 10 stock)**, hook restored, status=1,
corrupt-sink refusal; **original-address mutant distinguishable**
(stage-2 image patches B, W-target leaves stock — gate tells them
apart); cap/slot-base/table-base mutants bite. Length/span self-checks
in driver (368 B fits layout-B 432 B span; spans asserted per write).

## S1-long silence protocol

Driver: full validated install flow (pins, writes, publish pop,
install pop, status/counter/hook verification, report-word check for
stage-1), then prints `SILENCE START <time>` + watch instructions,
**sleeps with zero USB traffic** for `--watch` s (default 600),
then ONE liveness read: success ⇒ CLEAN (common path cleared over the
full window); timeout ⇒ WEDGE (fault in the common install path — a
third class). W-target driver: identical install+silence pattern with
its own go string.

## Handoff

- **Go strings:** `OWNER-GO-T361-S1LONG`, `OWNER-GO-T361-WTARGET`.
- **W-target SHA + address:** `864df2c8…` at `0x40E4EC2C` (record 11 W5).
- **Validator should re-derive first:** (1) the W-target patch-loop
  literal (disassemble the build: store target is `0x40E4EC2C`, value is
  the displaced word, verify loop untouched); (2) S1-long's unchanged
  stage-1 pin (`8bc80235…`); (3) the silence (driver sleep loop sends
  no USB — read the code path).
- **Single best next check:** re-run `.venv/bin/python3
  scripts/patches/t361_gates.py` + `t361_silent_rounds.py --self-test`.

*No live work was performed. The lead owns round sequencing and Linear
integration; nothing here is promoted.*
