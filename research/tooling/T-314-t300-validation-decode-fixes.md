# T-314 — the T-300 decode/validation fixes (XHF-530)

**Task:** T-314 (Linear `XHF-530`) — the owner's work-package item E, plus the
T-313 sign-off condition C3 (the stale `t271` tool pin and the
`t300-validation` `37f1b8e3…` expectation). **Date:** 2026-12-04. **Role:**
disassembly analyst. **Scope:** static/offline, output-only. No device, no USB,
no network, no live round, no Linear writes, no commits. Nothing that is sent
to a camera changed: every edit is a decode/print/validation change.

**Base:** repo HEAD `a86c248` (T-313 sign-off). `tools/h12/sidc-payload.py`
`5cc2c9b5…`, `scripts/disassembly/t294_dual_read_session.py` `145fabd1…`.
**Method:** the whole change set was built and verified in a `git archive HEAD`
export under `$TMPDIR/opencode/xhf-t314-work` (the task's permission boundary:
`tests/` and `research/tooling/` are outside the analyst's write grant). The
export's `firmware/` and the one un-committed capture are read-only symlinks to
the repo. The delivered patch is checked with `git apply --check` against repo
HEAD; the lead applies and re-verifies in-repo.

## Bottom line

- **PASS — the suite runs to completion.** `tests/t300-validation.py` now
  reports **278 checks, 46 FAIL** (two runs byte-identical). All 46 failures
  are the recorded stale-image V0/A/B results (the T-300 image is now 128 words
  / `40837405…`, not the 126-word `2c48c2b5…` the old V0/A section derives);
  they are preserved, not masked. **Every D/F/G check PASSes.**
- **PASS — the driver decode is corrected.** `_decode` now reads the key gate
  at byte `0x100040B4` only and the strap name at byte `0x100040B9` only
  (single `LDRB` semantics, T-311 claim set 2), splits the name on a **real
  NUL**, joins the decode with a **real newline**, and appends the corrected
  F107 routing text after the historical (overturned) lines. The dated F107
  comment above the `DEFAULT` line is untouched.
- **PASS — the F107 address/base mutant gate.** 18 mutants, each changing
  *what is read* (capture key/base, byte offset, or the driver text/output the
  check scans), and each makes its target check FAIL. The two T-311 vacuous
  cases (`desc` slice shift, `name` −1 shift) are now covered by the byte-only
  checks and their +1-byte read mutants.
- **PASS — the battery stays green:** `t306-driver-safety.py` **145/145**
  (27,090 runs), `t306-mutation-controls.py` **20/20**, `t311-address-gate.py`
  **271/0**, `t311-existing-gate-probe.py` **43/0**.
- **PASS (C3) — the `t271` tool pin is re-pinned** (`ad70b7e3…` → `5cc2c9b5…`,
  dated comment); V6.1a now passes. V6.10/V6.11 still fail for a **pre-existing,
  pin-independent** reason (the T-268 amendment no longer reverse-applies to
  the evolved tool); see "Recorded failures".

## 1. The crash: cause and fix

`tests/t300-validation.py:207` (old numbering):

```python
bad4 = list(W); bad4[77] = 0; kind, info, mem, loads, stores = run(0x10004054, 4, words=bad4)
ck(mem.get(OUT + 0x28) == 2 and mem.get(OUT + 0x2C) == (0xCD + 0xAB),
   "B planted shift defect changes COUNT/SUM", f"{mem.get(OUT+0x28)}/{mem.get(OUT+0x2C):#x}")
```

The planted `W[77] = 0` makes the own-interpreter return `("fault", …)` with an
empty `mem` **before** the `STR` to `OUT+0x2C`. The `and` short-circuits the
boolean, but the detail f-string is evaluated eagerly and `#x`-formats `None`
→ `TypeError`, aborting before D7–D19 ever run. Fix: a one-line `hx()` helper
(`"None"` for `None`, `#x` otherwise) used in the detail. The check now records
its true result (`FAIL … [None/None]`) instead of crashing.

## 2. `scripts/disassembly/t300_strap_read_session.py` (`9eb693be…` → `976495ba…`)

Output/decode only; the C-3 guard/generation wiring and the dated F107 comment
are untouched.

1. **Byte-only decisions.** The 5-byte `desc` and 11-byte `name` slices remain
   only for the human-readable hex/name display; the decisions use
   `key_byte = raw[0:1]` (B4) and `name_byte = raw[5:6]` (B9):
   `any(key_byte)` / `any(name_byte)`, never `any(desc)` / `any(name)`. This
   removes the T-311 decode defect (`B4=0,B5≠0` printed ARMED; `B9=0,B10≠0`
   printed LIVE) without changing the printed descriptor hex.
2. **The escaping defect.** `name.split(b'\\x00')` was a four-character bytes
   literal (backslash, `x`, `0`, `0`), so it never split. It is now
   `name.split(b"\x00")` (a real NUL): a name is cut at its terminator.
   `return "\\n".join(lines)` → `return "\n".join(lines)`, and the three
   capture-file writes use real newlines, so the capture text is multi-line.
3. **Corrected F107 decode appended.** The historical lines
   (`DEFAULT card name …`, `row-6 … NOT live`) are kept as the record the dated
   comment describes; immediately below them the decode now prints the
   corrected model: a blank strap name hands `D:\firmware.brn` to the **generic
   loader `0x4000F270`** (a volatile boot of unknown effects), **not** the
   `.brn` card ISP (F107 / XHF-521; F108 / XHF-522). The date/comment block is
   byte-identical to HEAD.

**Expected-substring changes (D7–D10): none.** The byte-only and escaping fixes
preserve every substring D7–D10 look for (`all NUL`, `NOT live`, `no key gate`,
`UPD's gate ran`, `STRAP NAME IS LIVE`, `HELLO.TXT`, `key gate is ARMED`,
`APP's own gate`, `auth arm 2`, `NO gate ever wrote`, `ANY OTHER VALUE`). The
only D-section expectations changed are **D4** and **D13**, for reasons other
than the decode fix (below), plus the two new byte-only checks D7b/D8b.

## 3. `tests/t300-validation.py` (`b36dad04…` → `4075da87…`)

- **Crash fix** (§1).
- **D4 reconciled.** The old check expected `build validation (24)` in the
  driver; that print was rewritten by the T-300/T-313 work (it now says
  `the build validation, and the ABI gates (13)`). D4 now checks the current
  text. This is stale-test reconciliation, not a masked defect.
- **D13 reconciled.** The old check asserted `"0x82" not in dsrc` (the T-300-era
  omission). That omission was fixed at `fcbb6d3`; the decode now carries the
  masks, so D13 asserts presence of `0x82/0x0C/0x04`, `union 0xFE`, `0/1/2/9`.
- **F1 self-needle excluded.** F1's `git grep` needle was the old SHA literal
  in this same file, so F1 could never pass at HEAD. The pathspec now excludes
  `tests/t300-validation.py` (a needle is not a pin).
- **F2/F3 current tool.** `37f1b8e3…` → `5cc2c9b5…` (the t294 build validation
  now carries `5cc2c9b5…` twice; T-313's leftover 5, condition C3).
- **New byte-only checks.** D7b (`B4=0,B5=1` → `no key gate`) and D8b
  (`B9=0,B10=1` → `all NUL`/default, not LIVE) pin the corrected single-byte
  decisions on the mixed descriptors the old `any(slice)` tests got wrong.
- **The F107 read-mutant matrix.** 18 mutants, each a one- or two-edit
  in-memory/temp-file variant of the driver; the on-disk driver is never
  edited. Each mutant is asserted to flip its target check from PASS (the real
  run) to FAIL.

## 4. The mutants and their bites

| Check | What the mutant changes that is READ | Result |
|---|---|---|
| D7 | gate word read `0x10001300` → `0x10001304` (auth block) | bites |
| D8 | name display `raw[5:16]` → `raw[6:16]` (+1 byte) | bites |
| D9 | gate word read `0x10001300` → `0x10004054` (boot flags, `0x00ab`) | bites |
| D10 | gate word read `0x10001300` → `0x100040B4` (zeros) | bites |
| D7b | key byte `raw[0:1]` → `raw[1:2]` (B5) | bites |
| D8b | name byte `raw[5:6]` → `raw[6:7]` (B10) | bites |
| D1 | `ENTRIES` padded len 4 → 8 | bites |
| D2 | padded len 4 → 6 + import-assert bypass | bites |
| D3 | a preflight test filename in the source | bites |
| D4 | the preflight print text | bites |
| D6 | the read-back slice `ln//4` → `ln//8` | bites |
| D13 | a mask string `0x82` → `0x02` in the source | bites |
| D14 | `if c != 0x2001 or not odata:` → `or odata:` | bites |
| D15 | `if not handles:` → `if handles:` | bites |
| D16 | `preflight` → `preflite` (order read) | bites |
| D17 | `if not _brn_guard` → `if _brn_guard` | bites |
| D18 | plan output `T-300 --plan` → `T-301 --plan` (temp subprocess) | bites |
| D19 | refusal output `REFUSED` → `DECLINED` (temp subprocess, still rc2) | bites |

**D12 is exempt by construction:** it is a pure constant-arithmetic check
(`0x70|0x82|0x0C|0x04 == 0xFE`) with no load or compare, so the read-mutant gate
does not apply. It is retained as the plan's mask-union record.

The `t311-existing-gate-probe` D7/D8 extraction is unchanged and still 43/0:
its `desc`-slice and `name` −1 mutants remain **vacuous** (they shift only the
display slice, not the byte decision), and its `name` +1 mutant is still
**caught** by D8. The new t300-validation mutants close the gaps T-311 found
(the source-key/base shifts the probe did not plant).

## 5. Re-pin table (every living site; historical records get dated addenda)

| File | Site | Old | New |
|---|---|---|---|
| `scripts/disassembly/t300_strap_read_session.py` | the file | `9eb693be…` | `976495ba…` |
| `tests/t306-mutation-controls.py` | `PINS["t300"]` (only change to the file) | `9eb693be…` | `976495ba…` |
| `tests/t311-address-gate.py` | `PINS["driver"]` | `9eb693be…` | `976495ba…` |
| `tests/t311-existing-gate-probe.py` | `PROBED` driver | `9eb693be…` | `976495ba…` |
| `tests/t311-existing-gate-probe.py` | `PROBED` t300-validation | `b36dad04…` | `4075da87…` |
| `tests/t313-signoff-probes.py` | `PINS` driver | `9eb693be…` | `976495ba…` |
| `tests/t300-m2s-build-validation.py` | `DRIVER_SHA_EXPECTED` | `9eb693be…` | `976495ba…` |
| `tests/t271-sparse-l1-validation.py` | `TOOL_SHA256` (C3) | `ad70b7e3…` | `5cc2c9b5…` |
| `tests/t300-validation.py` | F2/F3 tool expectation (C3) | `37f1b8e3…` | `5cc2c9b5…` |

No other `.py` site carried `9eb693be…` (grep). `t276`/`t278` retain
`ad70b7e3…`/`6ca965f0…` as pre-apply lineage pins (their suites pass); they are
not living pins. The one historical report that recorded `9eb693be…` as a current
pin (`research/tooling/T-313-driver-conditions-c3-c4.md`) gets a dated addendum;
its body is not rewritten.

**Why `t271` went stale:** its `TOOL_SHA256` was the T-268-era applied tool
(`ad70b7e3…`, also the T-276 staged hash). The tool then moved through T-276
(staged), T-278 (applied `6ca965f0…`) and the T-300/T-313 lineage to
`5cc2c9b5…`. Re-pinned to the current tool; the T-271 epoch record keeps the
old hash.

## 6. Commands and outputs (all in the export unless noted)

```
python3 -I tests/t300-validation.py        # 278 checks, 46 FAIL, rc 1
python3 -I tests/t300-validation.py        # second run: diff -q byte-identical
python3 -I tests/t306-driver-safety.py --json .../suite.json
   -> T306 SUMMARY: 145/145 properties PASS; 27090 recorded runs   rc 0
python3 -I tests/t306-mutation-controls.py
   -> T306 CONTROLS: 20/20 bite; originals unchanged (SHA-256 re-verified)   rc 0
python3 -I tests/t311-address-gate.py      -> 271 checks, 0 failed   rc 0
python3 -I tests/t311-existing-gate-probe.py -> 43 checks, 0 failed   rc 0
python3 -I tests/t300-m2s-build-validation.py -> 26 checks, 0 FAIL
python3 -I tests/t300-m2s-image-audit.py      -> 56 checks, 0 FAIL
python3 -I tests/t300-m2s-emulation.py        -> 66 checks, 0 FAIL
python3 -I tests/t300-abi-gates.py            -> 13 checks, 0 FAIL
python3 -I tests/t313-signoff-probes.py       -> 22/22 PASS
python3 -I tests/t271-sparse-l1-validation.py -> 121/123 PASS (see below)
```

The two `t300-validation` runs are byte-identical. `t311-address-gate` also
required a semantic follow-through: its T300.2c/2d checks asserted the T-311
**divergence** (`firmware REGISTER, driver says ARMED`); with the driver fixed
they now assert **agreement** (`driver NO key gate` / `driver all NUL`) and
pass 271/0. That is a test of the corrected behavior, not a pin change; it is
disclosed here.

## 7. Recorded failures (not masked)

**V0/A/B — 46 stale-image FAILs.** These were already failing at HEAD before
the crash (T-311 §3: "after V0/A failures against the rebuilt v6 image") and
are preserved verbatim. The rebuilt m2s image is 128 words / span `0x1B0` /
27 blocks / `40837405…`; V0/A/B still derive the T-300 image (126 words /
`0x200` / 32 blocks / `2c48c2b5…`). Fixing them is a re-epoch of the T-300
image section, outside this bookkeeping task.

**The pre-crash B-section outcomes, verbatim (16, unchanged from HEAD; the
last line is the check that used to crash):**

```
FAIL B 0x10004054: own-interpreter exit [115]
FAIL B 0x100040b4: own-interpreter exit [115]
FAIL B 0x10001300: own-interpreter exit [115]
FAIL B 0x10001304: own-interpreter exit [115]
FAIL B non-match wrong counter: silent return, STATE untouched [runoff]
FAIL B non-match wrong mode: silent return, STATE untouched [runoff]
FAIL B out-of-whitelist (0x10004058,4): E1 TERMINATED [runoff/225]
FAIL B out-of-whitelist (0x10004000,4): E1 TERMINATED [runoff/225]
FAIL B out-of-whitelist (0x10001308,4): E1 TERMINATED [runoff/225]
FAIL B out-of-whitelist (0x10004054,8): E1 TERMINATED [runoff/225]
FAIL B out-of-whitelist (0x10004054,16): E1 TERMINATED [runoff/225]
FAIL B unaligned base: silent return [runoff]
FAIL B unaligned len: silent return [runoff]
FAIL B planted padding over-read is DETECTED by own load census [[('ldr', 1088745704), ('ldr', 1088744224), …]]
FAIL B planted padding plant changes COUNT to 4 [0]
FAIL B planted shift defect changes COUNT/SUM [None/None]
```

**`t271` — V6.10/V6.11 (pre-existing, pin-independent).** After the re-pin:
`121/123 checks PASS`. V6.1a passes. V6.10 (`--emit-patched-tool` byte-identical
to the applied tool) and V6.11/V8.4 (`t268 --check`) fail because
`t268_sparse_l1.py` reverse-applies its T-268 amendment to the **current**
evolved tool and the hunk no longer matches (`hunk 1 (reverse) matches 0
times`). This predates T-313/T-314 and is not a hash-pin failure; re-epoching
the T-268 reproduction to its commit-era tool is a separate task.

**Leftover, disclosed:** the driver header docstring still carries the old F107
routing sentence. The dated comment above the `_decode` print says so and was
not disturbed per the task; the live decode now prints the correction.

## 8. Grade and next experiment

**PASS** for T-314's acceptance: the suite runs to completion with real
D7–D19 verdicts; every new read-mutant bites; the pinned battery is green;
every moved pin is re-pinned; the pre-crash B outcomes are preserved verbatim.

**Single best next experiment:** the lead applies this patch at `a86c248`,
re-runs the five pinned commands in-repo, and re-checks the two changed
behavior sites (`t311-address-gate` T300.2c/2d, the `t300-validation` D7b/D8b)
with its own decode stub. If the T-300 validation is to remain a living suite,
the next smallest separate task is to re-epoch its V0/A/B section to the
current 128-word `40837405…` image (a test-only re-derivation), since those 46
FAILs are the only remaining red in the file.
