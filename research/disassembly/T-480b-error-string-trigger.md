# T-480b — `ERROR!` trigger pinned: calibration-only screen (no normal-use trigger); no everyday alternative in stage 28/29

**Task:** T-480 follow-up (XHF-732 family). **Role:** `disassembly-analyst`. **Mode:** static,
offline Tier 0, read-only. HOLD stands. No image built, no firmware executed, no Linear write.
**Outputs (this task only):** this report and `scripts/disassembly/t480b_trigger_check.py`
(SHA-256 `be69f070b716b4665b58e08fa6d185a7e9bd05dd8fd285896799e4de32374854`).
**Reproduce:** `python3 -B scripts/disassembly/t480b_trigger_check.py` → **27 PASS, 0 FAIL,
exit 0**, deterministic (two runs byte-identical). Inputs hash-pinned in-run (stock
`3c1c6629…`, slice `80350bd2…`, `flash_gate.py` `57d24270…`). Branch targets recomputed with a
script-local decoder.

## What was NOT emulated or tested

- **No execution/emulation and no on-camera observation.** The chain below is word-proven
  static control/data flow; whether any production message sets `gsUI.uwMode = 0xE300` was
  **not** closed (bounded negative search only — no `movw #0xE300` writer exists in the slice;
  the value is table/message-driven). "Calibration-only" is graded accordingly.
- **Font rendering / exact pixel layout not emulated.** Screen geometry is reported in the
  draw helper's own coordinate units from the immediate operands, not in physical pixels.
- **The quarantined legacy-mode route was not investigated or proposed** (per AGENTS.md it
  belongs solely to the calibration researcher). Nothing here recommends entering any
  service/calibration mode.

---

## 1. Verdict

| Question | Answer | Grade |
|---|---|---|
| Exact path to site-1 draw (`0x405857AC` of `0x40BDBFD3`) | Fully traced (Table 1); every link word-asserted | **CONFIRMED-static** |
| Owner-doable **normal-use** action reaching it (card pull/lock, playback, lens/AF, USB, battery…) | **None found.** The screen is an AF-lamp **calibration** error drawer gated by service-view + calibration-session RAM state | **NEGATIVE (bounded)** — mechanism CONFIRMED, "no normal trigger" PROVISIONAL-bounded |
| Is `'O'→'Z'` @ APP `0xBDBFD6` on the exact drawn byte? | **Yes** — idx 3 of the string object loaded @`0x40585768`, drawn @`0x405857AC` | CONFIRMED |
| Task-2 everyday alternative (stage 28/29 direct-draw)? | **None found** in the bounded census (82 hits reproduced; 0 in everyday UI functions) | NEGATIVE (bounded) |

**Do not use `ERROR!`→`ERRZR!` as the proving check**: the edit lands on the right byte of a
real drawn string, but the owner cannot reach that screen in normal camera use.

## 2. The exact chain (site 1)

`FUN_405856DC` (`[0x405856DC,0x4058584C)`) contains **no conditional branch at all** before the
draw — selection happens entirely above it (script: zero conditional branches in
`[entry,0x405857AC)`). Caller-supplied `r0` is a message-string pointer (`r6=r0`).

| # | Site | Words / instruction | Meaning |
|---|---|---|---|
| 1 | `0x404D5090–98` | `ldr r2,=gsUI` pool; `movw r3,#0x1008`; `ldrh r3,[r2,r3]` | `r3 = *(u16*)(gsUI+0x1008)` (= `gsUI.uwMode`) |
| 2 | `0x404D50C8/CC` | `cmp r3,#0xE300`; `beq 0x404D5110` | special view `0xE300` selected |
| 3 | `0x404D5114` | `bl 0x405DB640` (sole caller, raw-census) | AF-lamp calibration handler (`----------------AFLAMP REFLASH---------------` @ VA `0x40C014E3`; `CurCalibItemSelect` strings) |
| 4 | `0x405DB640` head | `cmp r0,#0xF000000C` → toggle arm `0x405DB6B4`; `0xF0000002` → `0x405DB724`; `0xF0000007` → `0x405DB778` | sub-message dispatch inside the calibration handler |
| 5 | `0x405DB7F4` gates | `ldrh [state+0xA]==0` else exit; `ldr [state+4]!=0` else exit (`state = 0x413E3D98` pool @`0x405DBBCC`) | calibration session must be active with an item selected |
| 6 | `0x405DB880–88C` | `ldrh [state+8]`; `cmp #0`; `beq` skip; `bl 0x405DA76C` | lamp/state flag must be on (toggled only by sub-msg `0xF000000C` @`0x405DB6D8/E4` inside this handler) |
| 7 | `0x405DA76C` loop `0x405DA7A0–E0` | 30 iterations; `*(u16*)*entry & 4`; `tst (1<<i), [curRow+0x28]`; `bl 0x405DA6F8` @`0x405DA7CC` (sole caller) | first runnable calibration item `i` wins; table base `0x40E13DEC`, stride `0xB4` (pool @`0x405DA7F8`) |
| 8 | `FUN_405DA6F8` | `cmp r4,#8/#4/#0x40/#0x80`; `memcpy(sp+4, 0x40C01165, 0x3C)`; `bl 0x405856DC` @`0x405DA75C` (sole caller of draw fn) | only `i∈{2,3,6,7}` draw; other `i` return silently |
| 9 | `0x40585768/AC` | `ldr r7,=0x40BDBFD3`; `bl strlen` (`0x40008CAC`); centering; `str r7,[sp]`; `bl 0x405845E0` | **`ERROR!` drawn** |

Row masks at `+0x28` for the drawing items (file bytes): row2 `0x0`, row3 `0x4`, row6 `0x84`,
row7 `0xC` — the current-row mask must contain bit `i` **and** descriptor `i` must have flag
bit 2 (descriptors are RAM objects at `0x40E4DFxx`, outside the slice file; flag logic
word-proven, descriptor contents runtime). Slot messages drawn as line 3 (struct @
`0x40C01165`, 0xC-stride): type4→`OB`, type8→`AGC`, type0x40→`Light DPC`, type0x80→`Dark DPC`
— factory calibration item names. Sibling `0xE3xx` views dispatch to eye-sensor calibration
(`0x405DD0FC`) etc.: `0xE300` sits in the service/calibration view family, not shooting/
playback/setup. Card IN/OUT, lock-switch, USB and battery handling live in entirely different
dispatcher branches (same dispatcher function, different `uwMode` values) and cannot enter
this chain without first entering view `0xE300` with calibration session state live.

**Expected screen (helper coordinates, all four lines always drawn together):**
`ERROR!` at y=`0xCB`, `Executes` at y=`0xF3`, `<item>` (`OB`/`AGC`/`Light DPC`/`Dark DPC`) at
y=`0x11B`, `First` at y=`0x143`; each line horizontally centred by
`x = uxth(((0x16C − 15·len) >> 1) + 0x92)` (15 units/char, then scaled by the helper
`0x405845E0` against screen halfwords; background panels drawn beforehand via `0x401FB4D0`).
Literal screen text sequence: **`ERROR!` / `Executes` / `<calibration item>` / `First`**.

## 3. Site 1 vs site 2 (why T-480 P1 must not be used as-is)

| | Site 1 `FUN_405856DC` | Site 2 `FUN_405859EC` (single caller `0x4051F7B8`) |
|---|---|---|
| `ERROR!` load | `0x40585768` (`r7`) | `0x40585A18` (`r5`) |
| Draw calls | `bl 0x405845E0` ×4 — **real** (helper forwards string ptr to `0x4029F0C4`) | `bl 0x401FECC4` ×4 (`0x40585A6C/AA8/AD8/B0C`) — **stub** `mov r0,#1; bx lr`, args ignored |
| Other lines | `Executes`, caller msg, `First` | `Read EEProm`, `Reupdate FW` (@`0x40BDBFF5`) — also stub-fed |
| Verdict | drawn (calibration screen only) | compiled out in this build; invisible regardless |

The proposed byte is nevertheless on the exact site-1 string object: APP `0xBDBFD6` holds
`0x4F` (`'O'`), idx 3 of `ERROR!` @`0x40BDBFD3` (stage 29 band B). Correct byte, unreachable
screen.

## 4. Task 2 — bounded everyday-screen census: negative

Method reproduced in-script: all NUL-terminated printable strings (5–32, no `%`, letters) in
stage 28/29 (excl. `.bss`/`MODEL_BASIS`/`OVERWRITTEN`), LDR-literal sites with a draw call
(`0x405845E0`/`0x4029F0C4`/`0x4029DB6C`) within 64 instructions → **82 hits reproduced
exactly; 0 hits inside `ViewOsd*`/`PlaybackOsd*`/`SetupMenu*` functions.** Classification of
the 82: DPC/thermal calibration progress (`Checking`, `Merging`, `DP NUM:`…), eye-sensor
calibration (`Press PB to Leave…`), factory test mode (`Enter Test Mode`, `RTC :`, …),
LCD/USB test prompts, stub-fed error lines (site 2 family), and paths/keys. Deep checks:

- **`Plug Out USB!!` family** (table @`0x40BDBC84`: `Plug Out USB!!`, `Plug in Type-C speaker`,
  `Press PB Key.`, `Playing`, `Done! Plug in USB back`; drawn via `0x405845E0` @`0x40584CD0`):
  caller chain is `FUN_4052241C` — **`ClbtDbgMsg_Thread`** (calibration debug thread, zero
  direct callers) — service-only. Rejected.
- **`Err:S1 & S2 both press!`** (@`0x40587000`, tail-draw via `0x4029DB6C`): **zero direct
  callers** of its function in the whole slice. Reachability unprovable. Rejected.
- **`Test123`** (stage 28, T-480 P2 leg): excluded per instructions (debug/background overlay).

Blind spots: draws mediated by `snprintf` buffers whose literal is a format (excluded by the
no-`%` rule — such strings are formats, not display text), `StringIDDraw` resource text (the
surviving everyday labels — by construction not APP-resident), and computed-index table draws
outside the censused helper set. Within the stated method, **no stage-28/29 string is both
direct-drawn and displayed on a guaranteed everyday screen**.

## 5. Recommendation

Do not spend the proving flash on `ERROR!`, `Reupdate FW`, the USB-prompt table, or `Test123`:
none is owner-visible in normal use. The remaining static options are strategy decisions for
the owner/lead, not further string hunts in stage 28/29: (a) accept visibility **during the
proving flash's own update screens** (a different, `%`-format-heavy string class — needs a new
bounded task), or (b) relax "normal use" to a named service screen via the proper gated
process. Smallest next experiment: none on-camera; lead/owner picks (a) vs (b).

*Offline, read-only. No Linear write. The lead owns canonical grades and the Linear record.*
