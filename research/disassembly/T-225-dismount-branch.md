# T-225 — Which DisMount branch does PTP op 0x1025 take with an SD card present?

**Task:** T-225 (Linear XHF-394). Static, read-only, offline. No device, no firmware writes, no extraction, nothing executed, no Linear/Notion writes.
**Script:** `python3 -I scripts/disassembly/t225_dismount_branch.py` → **234 PASS, 0 FAIL**, exit 0. `--check` prints only the checks. Two runs byte-identical. Script SHA-256 `2d9b00e5b9d326a43dd366e33ef8174a68c4ff019d86f1752705c532d3e928c1`. Exit 1 = a self-check failed; exit 2 = slice hash/size mismatch or missing dependency.
**Slice:** `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (verified by `xhalf.load_slice("app")`; re-pinned in the script). `VA = 0x40000000 + file_offset` (**PROVISIONAL**). The slice ends at 0x40E38400; the struct audited here (0x40F129A0) is beyond it and is never read as data.
**Inputs:** T-223 @ `7a45849` (§2 T4/S1–S3, §5 G6, §8), T-224 @ `903ca3d` (V3, "single best next experiment"), T-222 @ `de57fb8`/`fe56738` (M1/MountMedia re-arm).

**Grades:** DIRECT = raw words, a whole-slice census, or a mechanically recomputed target. DATA FLOW = a value traced through registers/fields. RUNTIME = depends on device state, not graded PASS.

## 1. Result

**PASS (static, scoped) — the branch has a *precedence* T-223's G6 did not name, and in the ordinary card-present configuration it is decided without the flag.**

`0x40535DE4` is `DisMountStoreMemory` (log tag at 0x40BCDC80). With a card present and `arg != 0` (op 0x1025 passes P1 = 1) it evaluates **four** tests in this order:

| # | Test (raw words, in order) | Outcome |
|---|---|---|
| T1 | `40535E30 ldr r3,[r4,#8]` / `40535E34 cmp r3,#0` / `40535E38 0A000018 beq 0x40535EA0` | **status == 0 → `0x10002`** (remove + re-init). *The flag is never read.* |
| T2 | `40535E3C..40535E48 bl 0x405E915C(2, 0xA, &out)`; `40535E70..40535E80 bne 0x40535EA0` | card absent → `0x10002` |
| T3 | `40535E84 cmp r5,#0` / `40535E88 1A000002 bne 0x40535E98` | query failed (ret != 0) → **`0x2`** (flag-less) |
| T4 | `40535E8C ldrb r3,[r4,#2]` / `40535E90 cmp r3,#0` / `40535E94 0A000001 beq 0x40535EA0` | **flag != 0 → `0x2`**; flag == 0 → `0x10002` |

`r4 = 0x40F129A0` (pool 0x40535F00), so T1 reads `[0x40F129A8]` and T4 reads `[0x40F129A2]`. `0x10002` is the literal at pool 0x40535F14; `0x2` is `mov r0,#2` at 0x40535E98. The same log call before the branch prints exactly these three inputs: `"DisMountStoreMemory S %d %d %d"` (0x40BCDE50) with `r1 = arg`, `r2 = [0x40F129A8]`, `r3 = [0x40F129A2]`.

**So T-224's follow-up question splits in two.** `0x405E915C(2,0xA)` and `[0x40F129A2]` are **only** consulted when `[0x40F129A8] != 0`. `[0x40F129A8]` is written in exactly two places, both in `MountStoreMemory` (0x405365FC), with `MountMedia`'s return value: `0` = the last mount succeeded, `1` = it failed (or the card was absent and the mount was skipped).

The caller already guarantees the card-present precondition: the case body tests the same card bit before the call (`405CABA4 cmp r2,r5` with `r5 == 0`; `405CABAC bne 0x405CABC0`), so `DisMount(1)` at 0x405CABB4 is **not executed at all** while the card is absent/reset-pending. T2 inside `DisMountStoreMemory` is therefore a second, redundant check (it can only fire if the card is removed between the two instructions).

* `[0x40F129A8] == 0` — the boot default (BSS status; see §6 caveat) and the value left by any successful `MountStoreMemory` mount — → **`0x10002`, unconditionally**. This is the ordinary "card present and mounted" state, which is also the state required for G1 (`D:\EnablePTPAP.txt` must have been *read* from the card).
* `[0x40F129A8] != 0` — the last mount attempt failed — → T2/T3/T4 decide, and every reachable combination in that state ends at `0x2` **except** "query ok and flag == 0".

## 2. `0x405E915C(2, 0xA, …)` traced

| # | Element | Raw evidence | Grade |
|---|---|---|---|
| Q1 | `arg1 == 0xA` maps to sub-command `0` for the ioctl. `cmp r1,#8` (≠8), `sub r3,r5,#2` = 8, `cmp r5,#0xA` (Z=1, C=1), `cmpne` skipped, so `movls r1,#0` (cond LS) fires. | `405E9160 E3510008`, `405E917C E2453002`, `405E9180 E355000A`, `405E9184 13530001`, `405E9188 93A01000`, `405E918C 83A01004` | DIRECT |
| Q2 | `bl 0x4001234C(2, 0, sp)` — flags = 0, so all `sl`-gated paths are off. | `405E9194 E1A00004`, `405E9198 E1A0200D`, `405E919C EBE8A46A` | DIRECT |
| Q3 | On `r0 != 0` the accessor writes `*out = 0` and returns **1**. | `405E91A0 E2507000`, `405E91A4 13A03000`, `405E91A8 15863000`, `405E91AC 1A000058` → 0x405E9314 `E3A07001` | DIRECT |
| Q4 | On `r0 == 0` it dispatches on `r5` (`cmp #0x10`, `ldrls pc`); table base 0x405E91BC, **entry 0xA = 0x405E92B0** → `ldr r3,[sp,#0x24]` / `str r3,[r6]` / `mov r0,r7` with `r7 == 0`. | `405E91B0 E3550010`, `405E91B4 979FF105`, `405E91E4 = 405E92B0`, `405E92B0 E59D3024`, `405E92B4 EAFFFFD4` → 0x405E920C `E5863000`, `405E9210 EA000040` → 0x405E9318 `E1A00007` | DIRECT |
| Q5 | `0x4001234C` returns **1** when: the vfs mount-table scan (table `0x40D6418C`, pool 0x400126BC) does not match the drive (`0x40535E9C` path), `0x4002DDA4(drive)` returns NULL (`400123CC subs r4,r0,#0` / `beq 0x400126B0`), or `0x40030440` returns < 0 with flags bit 2 clear (`40012450 bge` / `400126B0`). It returns 0 otherwise (`400126A8 mov r0,#0`). | `400123CC E2504000`, `400126B0 E3A00001`, `400126A8 E3A00000`, pool `400126BC 40D6418C` | DATA FLOW |
| Q6 | `0x4002DDA4(drive)` = `[0x40E4C864 + drive*0x28]` — a **runtime** pointer table (`0` until a record is installed). `0x40030440` then requires a live mount record and calls the FS descriptor's `+0x64`. | `4002DDA8 E0000093`, `4002DDAC E59F2004`, `4002DDB0 E7920000`; pool `4002DDB8 40E4C864`; `4003047C cmp r0,#0` / `4003049C ldr r3,[r0,#0x264]` | DATA FLOW (targets are BSS) |

**Consequence:** `0x405E915C(2,0xA,..)` returns 0 iff drive 2 currently has a vfs device record *and* its FS descriptor's `+0x64` query succeeds. With a mounted card that is the expected state, but it is device state, not a constant: **RUNTIME**. Note it is only reached when `[0x40F129A8] != 0`, i.e. when drive 2's mount is *known to have failed* — the two tests are correlated, which is why T3's outcome is nearly always "failed" in that state.

## 3. Writer census for `[0x40F129A2]` (and for `[0x40F129A8]`)

The struct base 0x40F129A0 appears as a 32-bit value **20 times in the whole slice, all of them literal pool words**, loaded by **26** `ldr Rd,[pc,…]` instructions. There is no pointer table, no second copy and no literal load of 0x40F129A2 itself. The census resolves each immediate-offset store's base register backwards (≤ 8 hops / 160 words through `mov` and `add #imm`) to one of those 26 loads.

| Byte(s) | Writers | Meaning (from the code that sets them) |
|---|---|---|
| **+0x02** | **`0x4053602C` `strb r7,[r6,#2]` (r7 = 0, MountMedia entry); `0x405360B4` `strb r4,[r6,#2]` (r4 = 1, mount result < 0 and != 0x80000000); `0x4053610C` `strb r3,[r6,#2]` (r3 = 1, drive-2 FS-type/mount-status mismatch)** | the flag T4 reads |
| +0x08 | `0x40536688` `str r0,[r5,#8]` = `MountMedia(2)` result (or 1 on the card-absent skip); `0x405366A4` `str r0,[r5,#8]` = `MountMedia(1)` result on the `arg == 0` path | the status T1 reads |
| +0x00 | `0x405362D4`, `0x405362F0` (setter/driver; `strbne` when `+8 != 0`) | not used by this branch |
| +0x01 | `0x405362A4` (setter, `0x4001234C` copies it out as a field) | not used by this branch |
| +0x03 | `0x40536194` `strbeq` (drive 2 only) | not used by this branch |
| +0x04 | `0x40536660`, `0x40536694` `strh` (drive selector) | not used by this branch |
| +0x0C / +0x10 | `0x4053618C` media speed, `0x40536190` mount result (logged) | not used by this branch |
| +0x14 / +0x18..+0x27 | `0x40535C84` `str`, then `memcpy(base+0x18, r1, 0x10)` at `0x40535C90` (card id block, compared against `"EYEFI"`) | not used by this branch |

All three flag writers are inside `MountMedia` (0x40535FBC–0x405361D4), so **reachability is not in question**: `MountMedia` has 8 `BL` callers and one of them is 0x405CABBC in the same op-0x1025 handler. They run *after* `DisMount(1)`, so the value T4 reads comes from an earlier mount attempt (boot, card-insert arm, USB attach, a previous 0x1025).

Semantics check that matches the bytes: the flag is cleared to 0 at every `MountMedia` entry and set to 1 only on a negative mount result or on a drive-2 FS-type/mount-status mismatch, i.e. it is a media-error latch, and `[0x40F129A8]` is the "last mount succeeded" word. A second reader agrees: `0x4053670C` returns `0x1002` when `+8 != 0 && +2 == 0` and `0x1003` when `+8 != 0 && +2 != 0`.

## 4. What each branch does to the F81 chain (and where G6 really sits)

| # | Link | Raw evidence | Grade |
|---|---|---|---|
| B1 | `0x10002` → `0x400BD1FC`: `uxth r4` = 2 → `vfsUnmount(2)`, then `tst r5,#0x10000` true → `0x400BD3A0(2)`. `0x2` → `vfsUnmount(2)` only. | `400BD200 E6FF4070`, `400BD20C EBFD4B64`, `400BD210 E3150801`, `400BD214 0A000001`, `400BD21C EB00005F` | DIRECT |
| B2 | `0x400BD3A0` ends in `0x40021DDC(drive)`, which stores **0** into the per-drive state word `[0x40E4AF18 + drive*4 + 0x20]`. | `400BD418 EBFD926F`; `40021DE4 E0830100`, `40021DE8 E5802020` | DIRECT |
| B3 | `0x400C671C(drive 2)`: `0x40021DBC` returns non-zero **only** for state 1 (`subs r3,r0,#1; rsbs; adcs` — checked arithmetically) → `bne 0x400C67CC` skips activation and goes straight to `blx [r5+0x3C]`. Otherwise it calls `0x40021CA4`. | `400C67A0 EBFD6D85`, `400C67A8 1A000007`, `400C67CC E595303C`, `400C67D4 1A000006`, `400C67F4 E12FFF33`, `40021DBC..40021DD4` | DIRECT (scoped: the full writer census of the per-drive state word `[0x40E4AF18+drive*4+0x20]` was not done; the accessors read are 0x40021CA4/0x40021DBC/0x40021DDC) |
| B4 | `0x40021CA4`: state 1 → return 0 immediately (`0x40021CBC`); otherwise state = -1 (`0x40021CEC`), then it calls driver `+0x38` and returns **non-zero if that fails**. | `40021CB8 E3530001`, `40021CBC 0A000005`, `40021CE4 E3E03000`, `40021CEC E5863020`, `40021D68 E5945038`, `40021D74 E12FFF35`, `40021D90 1A000006` | DIRECT |
| B5 | Driver `+0x38` = `0x400BC48C` (pool `0x400BC680`), which is `mov r0,#2; bl 0x4004E9DC` and normalises the result to 0/1. `0x400BC48C` has **0** `BL` callers — it is only ever reached through the struct field. | `400BC490 E3A00002`, `400BC494 EBFE4950`, `400BC498 E2900000`, `400BC49C 13A00001` | DATA FLOW (struct is BSS) |
| B6 | **G6 is a real gate, but only on B1's flagged path**: if activation/init fails, `0x400C671C` takes `bne 0x400C67E8` and returns `0x80000000` **without executing the `blx`**, so `0x4004B9DC → vfsUnmount/vfsMount → AllocNode → C4` is never entered. | `400C67B4 E3500000`, `400C67B8 159F006C`, `400C67C8 1A000006`, `400C67EC E3A04102`, `400C67F4 E12FFF33` | DIRECT |
| B7 | On the flag-less path the device is still state 1, `0x40021DBC` short-circuits, `0x4004E9DC` is **not** called, and the `blx` still runs. G6 is bypassed, not failed. | same words as B3 | DIRECT |

So both branch values reach `vfsUnmount(2)`/`vfsMount(2,0)` (T-223 S3 stands), but they differ in whether the SD re-init sits between them.

## 5. One-line F81 scope consequence

**G6 is not an independent gate: with a card present the branch is chosen by the cached mount status `[0x40F129A8]`, which is 0 in the boot/default and in every successfully-mounted configuration — there the 0x10002 remove path always runs and G6 collapses to "the SD driver's `+0x38` init `0x4004E9DC(2)` must not fail"; `0x405E915C(2,0xA)` and `[0x40F129A2]` are only consulted when the last mount failed, and in that abnormal state they select the flag-less branch that bypasses G6 altogether.**

## 6. Remaining uncertainty, blind spots and alternatives

* **The status value is runtime, not constant.** `[0x40F129A8]` is written only by `MountStoreMemory` (two sites, both `MountMedia`'s return). "0 at boot" additionally assumes the region is zero-filled BSS: 0x40F129A0 is *outside* the slice, so the held bytes say nothing about its initial value. That assumption is stated, not proven. A failed mount attempt at any earlier point (bad FS, media error) flips the branch, which is exactly the T2/T3/T4 region of §1 and is reported as RUNTIME.
* **The census is a lexical store census.** Patterns: immediate-offset `STR/STRB/STRH` anywhere in the slice whose base resolves to one of the 26 literal loads. It would miss (i) a store through a base held in a register across a function call boundary, (ii) a base derived from a table (none exists: the 20 raw occurrences of 0x40F129A0 are all literal pools), (iii) Thumb, (iv) `memset`/`memcpy` over the struct — the only bulk write found is the 16-byte `memcpy` to `+0x18`, which cannot touch `+2` or `+8`, (v) another boot stage or component outside this slice. "No other writer in this slice" is a scoped statement, not "never written".
* **`0x400C671C` can also skip the init without the flag** if `0x40021C4C(2)` fails inside `0x400BD3A0` (it returns early at `0x400BD41C` before the deactivate). That leaves state 1, so B3's short-circuit applies and G6 is bypassed. Not traced further; it needs a missing device record, which is the same runtime condition as Q6.
* **Best alternative interpretation.** If `MountMedia(2)` never returns 0 in practice (i.e. one of `0x40233CB8`/`0x40233D14` always reports non-zero), then `[0x40F129A8]` is always 1 and T2/T3/T4 — not T1 — would decide, making G6 *never* a gate. The falsifiable discriminator is a single value: `[0x40F129A8]` in the camera's own log line `"DisMountStoreMemory S %d %d %d"` (0x40BCDE50), which prints arg, status and flag on every call. That is the cheapest test and it needs no new analysis.
* **Not re-derived here:** the USB/PTP path to the handler (T-214), the `+0x3C` = `0x4004B9DC` dispatch and the `vfsUnmount`/`vfsMount` → `AllocNode` → C4 chain (T-223, validated in T-224). This report adds only what T-224's follow-up asked for.

## 7. Correction/refinement for the lead (T-223 G6 wording)

T-223 §5 G6 says the branch "depends on `0x405E915C(2,0xA,..)` and `[0x40F129A2]`". That is true only for `[0x40F129A8] != 0`; the dominating test, evaluated first and short-circuiting both, is `[0x40F129A8]` at `0x40535E30`–`0x40535E38`. T-224 V3's ungraded note correctly left G1–G7 as RUNTIME; this report narrows **when** G6 can matter instead of grading it PASS.

## 8. Single best next experiment

Read one `"DisMountStoreMemory S %d %d %d"` line from the camera's own UART log during a normal card-present 0x1025 command and check the middle field (`[0x40F129A8]`). `0` confirms T1 and makes G6 a plain "init must not fail" precondition; `1` would mean the flag path is the live one. This needs owner approval for a read-only UART capture and no firmware work at all; statically, nothing further is needed to shorten the gate list, because the precedence is already pinned.

## 9. Reproduction

```
python3 -I scripts/disassembly/t225_dismount_branch.py           # full report
python3 -I scripts/disassembly/t225_dismount_branch.py --check   # 234 self-checks, exit 0
```

Self-check classes: slice re-hash/size pin; 14 op-0x1025 case-body words (the caller-side card gate); 31 DisMount branch words with every `beq`/`bne` target recomputed from `va+8`; the three pool words; 22 `0x405E915C`/`0x4001234C` words plus the jump-table entry `[0xA]`; 26 literal-load and 20 raw-value occurrences of 0x40F129A0; the whole-slice `+0x00…+0x27` writer census with the exact three `+2` and two `+8` sites; 28 MountMedia and 15 MountStoreMemory words; 31 consequence-chain words from `0x400BD1FC` to `0x400C67F4`; 9 detector controls (offset-shifted store, halfword-vs-word, a real store in the same function that must **not** resolve to the struct); and 6 Capstone 5.0.7 single-word class cross-checks.
