# T-404 — the live pre-install "FW file" refusal gate (map + reconciliation)

**Task:** T-404 (Linear `XHF-641`; failure record `XHF-640`; round report `XHF-612`;
build/readiness `XHF-638`). **Role:** `disassembly-analyst`.
**Date:** 2026-12-13. **Mode:** offline, read-only. No camera, USB, execution,
extraction, build, flash, or Linear/Notion write. `firmware/original/` opened
`rb` only and re-hashed; the git-ignored mod image read only for the diff.
Nothing was sent to any camera.

**Question:** which code produces the live "firmware file is corrupted. turn off
camera." refusal, what conditions lead to it, and which content check did the
T-402 executed-verifier model miss?

**Short verdict**

| Q | Answer | Grade |
|---|---|---|
| **Q1** | The live refusal is the **fail branch of the SetupBootFwUpdate UI handler** (`0x4048A2F0`, event `0xF6000031`): either the runtime flag byte `[0x40E6696F]` is 0, or `FUN_405AE02C` returns ≠ 2. `FUN_405AE02C` = copy `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` → **cross-core content verify `0x40583FC0`** → header/`FFSD_BRN` parse. On failure it displays **"Check FW file FAILED" / "Please turn OFF camera"**. No string containing "corrupt" exists in the update path (or anywhere in the APP/UPD except six APP + two UPD RTOS debug strings). The code's own name for the verify-failure class is **`BrokenFW`**. | **CONFIRMED** (path, conditions, strings); the exact owner-reported wording is **not in held plaintext** — scoped negative |
| **Q2** | The executed-verifier model covered the **boot-time in-image verifier** (`0x40000338`, loop `[0x40020000,0x40040000)`) and the **container additive sum `[0,T)`**. It never modelled the **pre-install cross-core FW verify** (`0x40583FC0 → WifiInterface_FWVerifyStart → 0x404CA1DC → IPC 0xFC000200`) that the update path runs on the staged file **before** the version compare. Stock passed it live (it reached the version gate); the mod failed at this step on the best reading of the live evidence (PROVISIONAL). All 7 changed bytes lie inside the staged file; the 5 APP bytes lie inside the APP part P7 (`0x1FC` does not); the trailer `V` is unchanged. | **PASS** (missed check named); algorithm of the verify **UNKNOWN** (not in held slices) |
| **Q3** | **The content verify runs BEFORE the version compare.** The version gate `0x40485F08` is called at `0x40498ED0` only when the verify (`0x40498EA8`) returns 0. Live, the mod failed the verify and **never reached the version gate** — so the 2.00.07 container scheme was **not** live-evaluated (neither accepted nor rejected). | **CONFIRMED** (instruction-level) |

---

## 1. Inputs and provenance (verified in-run; abort on drift)

| Artifact | Path | Size | SHA-256 |
|---|---|---:|---|
| APP slice (2.00) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2…62f1d923` (xhalf) |
| UPD slice (2.00 first stage) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb06…f4048976` (xhalf) |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c6629…0d755d68` (re-hashed) |
| Mod candidate (git-ignored) | `build/images/t402-auto-power-off-on-candidate.dat` | 165,795,434 | `a6a2b62c…cb309557` (re-hashed) |

VA convention: `VA = 0x40000000 + APP file offset` (**PROVISIONAL** repository
mapping; no claim below depends on a physical address). Container ranges are
absolute source offsets, **[start, end) end-exclusive**. The container APP part
is P7 `[0x08FE3D20, 0x09E1C120)` = APP offsets `[0, 0xE38400)`.

**Script (this task, new):** `scripts/disassembly/t404_gate_map.py`
(SHA-256 `49cfc4e6a018ff09af5b867843932fd32c76d73359873c30be75a9928554d5e4`).
Default run: **100 checks, exit 0** (stdout SHA-256
`5d8637a4dacc065eb94b7fe1fc0773f0c120a24ad939ad21264829b8349a091f`);
`--self-test`: those 100 + **7/7 mutants caught** = 107 checks (stdout SHA-256
`6cf842de383b0658d37fadf28a411b4e2f78e2ce0fb3ff337a1323f31bb54c3d`); two
consecutive runs byte-identical.
(Deliverable path deviation: writes under `tests/` were denied by the session
permission policy; the deterministic self-testing script lives at the
task-owned `scripts/disassembly/t404_*` path instead. It imports `xhalf`; no
copied loader/decoder, no hardcoded absolute paths.)

---

## 2. Q1 — the string census

### 2.1 "corrupt" case-insensitive, all held plaintext

| Slice | Hits | Meaning |
|---|---:|---|
| APP | 6: `0xADAE56, 0xADB0AC, 0xADB612, 0xADB64C, 0xADB96C, 0xADB9FE` | ThreadX object/stack debug (`CORRUPT`, `list CORRUPTED`, `system stack corrupted`, LZO `data corrupted`) |
| UPD | 2: `0x8ED34, 0x9CB06` | the same ThreadX debug block |
| Container | 9 | the 6+2 above plus the Linux kernel string `stack-protector: Kernel stack is corrupted` around container `0x82C6C09` (rawC) |

**No hit is in the update UI string block `[0xBAC0E0, 0xBAC340)`** and no string
`"firmware file"`, `"file is corrupted"` or `"FW file is corrupted"` exists in
the APP or UPD (scoped negative; the Linux rootfs is compressed — §10).

### 2.2 The update-path strings that exist

The live update UI block `[0xBAC0E0,0xBAC340)` (APP offsets; VA = +0x40000000):

| VA | String |
|---|---|
| `0x40BAC0E0` | `UIMode_SetupBootFwUpdate 0x%08X,0x%08X]` |
| `0x40BAC138` | `*** MSG_UI_SETUP_BOOT_FW_UPGRADE_START ***` |
| `0x40BAC16C` | `== Get FW file version : [%x.%02x%02x] ==` |
| `0x40BAC19E` | **`Update to FW Ver.%x.%02x%02x`** (`2.0007` for (2,0,7)) |
| `0x40BAC1BB` | `Press [PLAY] to start` (legacy text; the X half has no PLAY — owner correction) |
| `0x40BAC1D2` | `*** Check FW file FAILED ***` (log, ESC-coloured) |
| `0x40BAC1F7` | **`Check FW file FAILED`** |
| `0x40BAC20C` | **`Please turn OFF camera`** |
| `0x40BAC245` | `FW Update...` |
| `0x40BAC252` | `H:\FW_TEMP.DAT` |
| `0x40BAC288` | **`FAIL, turn OFF camera`** |
| `0x40BAC716` | `D:\FPUPDATE.DAT` |
| `0x40BAC726` | `nFWVerifyState: 0x%02X` |
| `0x40BAC73E/765/789` | `-BtTimeout!` / **`-BrokenFW!`** / `-Copy Failed!` |

**Discrepancy, stated plainly.** The owner reports "firmware file is corrupted.
turn off camera." The code-visible failure pair is **"Check FW file FAILED" /
"Please turn OFF camera"** (and, post-confirm, "FAIL, turn OFF camera"). If the
owner's wording is exact, its source is not in the held plaintext (compressed
Linux rootfs or a non-held component) — an explicit, scoped negative, not a
claim that no such message exists. The code's internal error taxonomy names the
verify failure **`BrokenFW`**, which is the same concept.

---

## 3. Q1 — where the warning is produced

### 3.1 The UI handler (the confirm screen and its fail branch)

Function `0x4048A2F0..0x4048A694` (`push {r4,r5,r6,lr}; sub sp,#0x68`, pop
`0x4048A690`). It only continues for event `0xF6000031` (`0x4048A328`), logs
`MSG_UI_SETUP_BOOT_FW_UPGRADE_START`, sets up the screen, then:

| VA | Word | Instruction | Role |
|---|---|---|---|
| `0x4048A434` | `EB048EFC` | `bl 0x405AE02C` | stage copy + verify + version parse |
| `0x4048A438` | `E59F2268` | `ldr r2,[pc,#0x268]` | pool `0x4048A6A8` = `0x40E65950` |
| `0x4048A43C` | `E301301F` | `movw r3,#0x101F` | offset |
| `0x4048A440` | `E7D23003` | `ldrb r3,[r2,r3]` | reads **`[0x40E6696F]`** (RAM) |
| `0x4048A444` | `E3530000` | `cmp r3,#0` | |
| `0x4048A448` | `0A00003A` | `beq 0x4048A538` | flag==0 → **fail branch** |
| `0x4048A44C` | `E3500002` | `cmp r0,#2` | `FUN_405AE02C` result |
| `0x4048A450` | `1A000038` | `bne 0x4048A538` | result≠2 → **fail branch** |

Success (`0x4048A454..0x4048A534`): formats `Update to FW Ver.%x.%02x%02x`
(pool slot `0x4048A6B8` → `0x40BAC19E`) and `Press [PLAY] to start`
(`0x4048A6BC` → `0x40BAC1BB`) — the live version/confirm screen.

Fail (`0x4048A538..`): logs the coloured `*** Check FW file FAILED ***`
(`0x40BAC1D1`), formats **`Check FW file FAILED`** (slot `0x4048A6D0` →
`0x40BAC1F7`, LDR at `0x4048A550` word `E59F1178`) and **`Please turn OFF
camera`** (slot `0x4048A6D4` → `0x40BAC20C`, LDR at `0x4048A55C` word
`E59F1170`), then draws the dialog (`0x401FECDC`). **This is the refusal that
appeared where the confirm was expected.**

Post-confirm `0xF000000F` path (`0x4048A5AC..`): shows `FW Update...`, calls
`0x405AEDAC("H:\FW_TEMP.DAT")`; nonzero → `FAIL, turn OFF camera`
(`0x4048A664`, slot `0x40BAC288`).

### 3.2 `FUN_405AE02C` — the staged-file gate (0x405AE02C..0x405AE30C)

| Step | Site / word | What it checks | Region (container [start,end)) | Return on failure |
|---|---|---|---|---|
| 0 | `0x405AE048 bl 0x404721AC` (PTP/data-acquire wait) | storage released | none | — |
| 1 | `0x405AE058 EBEE0D96 bl 0x401316B8` (=`vfsFileCopy`) | copy `D:\FPUPDATE.DAT` → `H:\FW_TEMP.DAT`; byte copy + length compare, **no digest** (T-401 §7) | `[0, 0x09E1D66A)` read | r4=0, log `copy %s failed` |
| 2 | `0x405AE068 EBFF57D4 bl 0x40583FC0` | **cross-core content verify of `H:\FW_TEMP.DAT`** | whole staged file (verifier-defined; §4) | falls through to `0x405AE074`, log `verify %s failed`, **r4=1** |
| 3 | `0x405AE0D4` | open `H:\FW_TEMP.DAT`, read `0x20` header bytes; short read fails | `[0,0x20)` | r4=1 |
| 4 | `0x405AE12C–0x405AE13C` | `memcmp(buf,"SUNP BURN FILE",0xE)` | `[0x000,0x00E)` | r4=1 |
| 5 | `0x405AE144–0x405AE170` | copy header `u32@0x1C` (=`0x08FE3D20`), seek there; error → `cannot seek to signature offset` | `[0x01C,0x020)` | r4=1 |
| 6 | `0x405AE17C–0x405AE1B4` | `malloc(0x1F00)`, read `0x1EFF` bytes, exact-length check | `[0x08FE3D20,0x08FE5C1F)` | r4=1 |
| 7 | `0x405AE1BC–0x405AE24C` | scan for `FFSD_BRN:`, `memcpy` 7 bytes, compare to **`KC36D10`**; mismatch logs `*** Project Name Different!` | string at `0x08FE46A4`, project bytes `[0x08FE46AD,0x08FE46B4)` | r4=1 |
| 8 | `0x405AE260–0x405AE28C` | `sscanf("v%X.0x%X.0x%X")` → `(major,minor,rev)` in globals `0x413E1440..`; log `ulNewVer/SubVer/ReVer`; **no comparison**; **r4=2** | version text `[0x08FE46B5,0x08FE46C1)` | success |

Return codes: **0** = copy failed, **1** = verify/parse failed, **2** = version
parsed. The UI success branch requires the flag byte and **2**.

### 3.3 The two conditions of the warning, exhaustively

The fail branch is reached iff **C-A** or **C-B** holds:

| Condition | What makes it true | Region | Algorithm / inputs |
|---|---|---|---|
| **C-A** `[0x40E6696F] == 0` | a runtime byte in RAM (`0x40E65950+0x101F`) is zero | RAM byte, not in the image | load + compare; the byte's setter and name are **UNKNOWN** |
| **C-B** `FUN_405AE02C(path) != 2` | the function returns 0 or 1 | see below | see below |

`FUN_405AE02C` returns **0** on the copy failure (step 1) and **1** on any of:
step 2 (cross-core verify ≠ 0), step 3 (header short read), step 4
(`SUNP BURN FILE` mismatch), step 5 (seek error), step 6 (short `0x1EFF`
read), step 7 (`FFSD_BRN:` absent / project ≠ `KC36D10`), step 8 (parse
failure). No seeds or keys are used by the held code; the verify's keys (if
any) are **UNKNOWN** and live outside the held slices (§4). For this image,
steps 3–7 are byte-unchanged (V1 keeps `07` parseable and `KC36D10` intact),
so **C-B is equivalent to "step 2 failed"** on the held evidence — a
PROVISIONAL narrowing, not a proof of the live instance.

**The parse accepts the T-402 V1 change.** `%X` reads `07` as 7 and the project
string `KC36D10` is untouched, so condition 7 cannot be the discriminator for
this image; the only image-dependent check before the parse is step 2.

---

## 4. Q1 — the cross-core content verify (`0x40583FC0`)

`FUN_40583FC0..0x40584088`, strings `Verify OTA FW [%s] [%d]`,
`NetLib_Wifisystem_OTAFWVerify`, `wait MSG_UI_WIFI_OTA_FW_VERIFY_DONE timeout`:

| VA | Word | Instruction |
|---|---|---|
| `0x40583FF8` | `EBFD1877` | `bl 0x404CA1DC` — `WifiInterface_FWVerifyStart(path)` |
| `0x40583FFC` | `E3500001` | `cmp r0,#1` (start returns 1) |
| `0x40584000` | `E1A04000` | `mov r4,r0` |
| `0x40584004` | `1A000014` | `bne 0x4058405C` (start failed → r4=1) |
| `0x40584014` | `E59F0074` | `ldr r0,[pc,#0x74]` → pool `0x40584090` = **`0xFC000200`** |
| `0x4058401C` | `E3072530` | `movw r2,#0x7530` = **30 000 ms** |
| `0x40584020` | `EBF9F30F` | `bl 0x40400C64` — IPC receive on `0xFC000200` with timeout |
| `0x40584034` | — | payload == 0 → **r4=0 (verified)**; else log `MSG_UI_WIFI_OTA_FW_VERIFY_DONE FAILE` and r4 stays 1 |

`WifiInterface_FWVerifyStart` (`0x404CA1DC..0x404CA2A0`) stores the path at
`[0x413CA050+0x56]` (word `E2840056`), logs `nOTAFWFilePath`, sends UI message
`0xF901` (`movw r0,#0xF901` at `0x404CA280`, send at `0x404CA284` →
`0x405B860C`). The reply arrives via `WifiInterface_NotifyFromWifi_FWVerifyDone`
(`0x404CA33C`), which posts the result to `0xFC000200` and logs a
`pFWVerifySetting->sz_pure_fw_path=%s Result=%d` line. A second path
(`sz_ota_fw_path`) is the staged container path.

**Interpretation (PROVISIONAL).** The verification itself executes on the
WiFi/Linux side (`PowerOn Linux`, `bIsLinuxOn`, `NetLib_Wifisystem_OTAFWVerify`,
shared RAM at `0x413Cxxxx`, IPC `0xFC000200`); the APP only starts it, waits
≤30 s, and reads the verdict. The **algorithm, keys and exact input region are
not in the held APP/UPD/PA-0** — the candidate home is the Linux rootfs inside
the container (SquashFS `hsqs` v4.0/gzip at container
**`[0x86C3D20, 0x8FD2820)`**, 9,497,344 B, inside rawC P9
`[0x82A3D20,0x8FE3D20)`), which is compressed and was not decompressed here.

Failure return semantics: `1` = verify failed / timeout (the state handler logs
**`BrokenFW!`**), `2` = "Wait Linux power on FAIL" (logged **`BtTimeout!`**).

---

## 5. Q3 — gate order (verify before version compare)

`SetupMenuVersionUpHandler` (`0x40498A40..0x404992EC`) runs the same sequence in
its `0xF0000007 / 0xF1000036` state:

| VA | Word | Instruction |
|---|---|---|
| `0x40498E6C` | — | `ldr r0,=D:\FPUPDATE.DAT`; `bl 0x404862C8` (precondition) |
| `0x40498E8C/E94` | — | `0x401316B8(D:\FPUPDATE.DAT, H:\FW_TEMP.DAT)` — copy; fail → **`Copy Failed!`** |
| `0x40498EA8` | `EB03AC44` | `bl 0x40583FC0` — **verify**; result logged as `nFWVerifyState: 0x%02X` |
| `0x40498EBC` | `E3570000` | `cmp r7,#0` |
| `0x40498EC0` | `1A000005` | `bne 0x40498EDC` — verify≠0 → error block (`BtTimeout` if 2, else **`BrokenFW`**) |
| `0x40498ED0` | `EBFFB40C` | `bl 0x40485F08` — **version gate**, reached only when verify==0 |

and `FUN_404869CC` (the WiFi-OTA upgrade variant) has the identical order
(`0x40486B24` verify → `0x40486B8C` gate).

**Answer:** the content verify is strictly **before** the version compare. Live:
the stock file passed the verify (it reached the gate and got the OlderVer
refusal), the mod failed the verify (`≈20 s` ≈ the 165 MB copy + verify wait) and
**never executed the 2.00.07 vs 2.00.06 comparison**. The container-version
scheme therefore has **no live result** yet.

---

## 6. Q2 — reconciliation with the executed-verifier model

### 6.1 What the offline model actually covered (T-402 review §2, T-396, T-377)

1. The **boot-time in-image verifier** rooted at `0x40000338`, executed over the
   image with the captured NAND header: the loop reads exactly
   `[0x40020000,0x40040000)`, accumulator `r7=0xDEFaf5`, then traps at the ROM
   service `blx 0x4E34`. Coverage boundary: `[0x40E37C00,0x40E38274)` (blob) and
   `[0x1F0,0x200)` (entry padding), with a biting negative control inside the
   loop. **Stock == mod on that leg.**
2. The **container additive sum** over `[0,T)` with zero-padded tail, and the
   recomputed `0x1FC` word (builder + validator).
3. The **version gate** decision tree on the actual `CurrVer`/`FFSD_BRN` bytes.

### 6.2 What was missed

The live pre-install **cross-core FW verify** (`0x40583FC0 → 0x404CA1DC →
IPC 0xFC000200 → WiFi/Linux verifier`). It is:

* **not executed** by the harness (it is not the `0x40000338` code, and its
  callee is an IPC service, not in-image code);
* **not modelled** by the additive sum (the mod's sum is 0 — the script
  re-derives it: `0x00000000`, `0x1FC = 0x03B26181`);
* **not covered** by the version-gate model.

The same omission exists in the prior consumer census: **T-401 §7 describes
`FUN_405AE02C` as "copy → open/read header → FFSD scan" and skips the
`0x405AE068` verify call between the copy (`0x405AE058`) and the open
(`0x405AE0D4`)**. The census's blind-spot list (#5, the compressed Linux side)
named exactly the place this check lives.

### 6.3 Byte-level prediction

The verifier's API input is the **path** `H:\FW_TEMP.DAT` (the byte-identical
staged copy; card re-hash confirms `a6a2b62c…`). All 7 changed bytes lie inside
that file:

| Run | Bytes | Inside `[0,T)` | Inside P7 | Inside `0x1EFF` parse window | Inside trailer `V` |
|---|---|---|---|---|---|
| `[0x1FC,0x1FE)` | 2 | yes | **no** | no | no |
| `[0x8FE46C0,0x8FE46C1)` (V1) | 1 | yes | yes | **yes** | no |
| `[0x9469DB4,0x9469DB5)` (V2) | 1 | yes | yes | no | no |
| `[0x9469F48,0x9469F49)` (V3) | 1 | yes | yes | no | no |
| `[0x9BC0A94,0x9BC0A96)` (E) | 2 | yes | yes | no | no |

* If the verifier digests/signs the **whole container** → all 7 bytes break it.
* If it digests the **pure FW/APP part** → the 5 APP bytes (V1, V2, V3, E);
  the `0x1FC` header pair is outside.
* The `0x1EFF` parse window alone cannot explain it: the parse accepts `07`
  and the project string is untouched (instruction semantics, §3.2).

### 6.4 Competing concrete hypotheses (both content-binding)

| # | Hypothesis | Byte evidence for | Byte evidence against | Grade |
|---|---|---|---|---|
| **H1** | The trailer **`V` is a 256-byte signature** over `[0,T)` (or a digest of it); the verifier checks it. The mod kept stock `V` while changing 7 bytes inside `[0,T)`. | `V` is exactly 256 B; metadata `+0x150 = T`, `+0x154 = 0x100` (V's length), `+0x158/+0x15C/+0x170 = 1`; the additive-sum domain excludes `[T,EOF)`; `V` is per-build unique; no reader in the held bare-metal (T-401), so a consumer must be outside. | No RSA/digest constants in held slices (T-401 §8); `V`'s purpose remains undecidable from bytes (T-399 §4). Not proven. | **PROVISIONAL** |
| **H2** | The verifier digests the **pure FW (APP part P7)** and compares against a value the builder cannot recompute. | `sz_pure_fw_path` field in the notify log; the APP part is the "pure FW". | Where the expected value lives is unknown. | **PROVISIONAL** |
| **H3** | The container additive sum under **different semantics** rejects the recomputed `0x1FC`. | — | The T-399/P0 algorithm is validated over four officials; the mod's `0x1FC` reproduces `sum[0,T)=0` exactly. Very unlikely. | **PROVISIONAL, low** |
| **H4** | The verifier compares the **container-declared version with the pure FW's internal version**. T-402 deliberately made them inconsistent: `FFSD_BRN = 2.00.07` (V1) while the APP's `CurrVer` immediates (V2/V3) say `2.00.00`. | The only new *semantic* inconsistency introduced by this image; stock is 6/6 consistent; live failed exactly at the first content gate; T-395's "no held consumer compares them" is scoped to the held APP. | Requires the verifier to parse both copies; no direct evidence it does. | **PROVISIONAL** |

H1 and H4 are both consistent with every observed fact; the discriminator is
the verifier's own code (next experiment, §9). **No modification can be
declared verifier-valid on the held bare-metal evidence alone.**

---

## 7. Prior claims touched (precise)

1. **T-401 §7 (the `FUN_405AE02C` path description)** omitted the
   `0x405AE068 → 0x40583FC0` verify call. That is a defect in the *path
   enumeration*, not in its offset/constant censuses.
2. **T-401 outcome (ii), §10** ("no reader" ⇒ `V` is **non-verifier**; "the
   updater's verifier is the additive sum over `[0,T)`"; "T-399's no-hole
   evidence completes for the whole container"): the *scoped* claim ("no
   semantic reader of the trailer in the held UPD/APP/PA-0 window") is
   untouched, but its use as a **whole-system** conclusion does not survive:
   the live install path runs a content-binding verify whose code is outside
   the held slices. `V` cannot be dispositioned non-verifier any more.
3. **T-399 §4** ("reader negative, bounded"; `V` purpose undecidable) remains
   correct and is now the pivotal open item.
4. **T-402 flash-readiness §2/§4** ("executed verifier"; "stock == mod across
   every image-driven leg" ⇒ readiness): correct on its own leg (the boot-time
   in-image check), **insufficient** as the live install gate. The readiness
   verdict is invalidated by live evidence; the report's ROM-leg bound is not
   the missing piece.
5. **T-395's "no held consumer compares the copies"** stands as written (held
   APP), but the design inference built on it ("the version inconsistency is
   safe") is falsified if H4 holds.

---

## 8. Per-link grades

| Link | Grade | Evidence |
|---|---|---|
| Warning = the UI fail branch at `0x4048A538` | **CONFIRMED** | words `E59F1178`/`E59F1170` + slots → `Check FW file FAILED` / `Please turn OFF camera` |
| Fail branch conditions: `[0x40E6696F]` and `r0==2` | **CONFIRMED** | words `E301301F, E7D23003, E3530000, 0A00003A, E3500002, 1A000038` |
| `0x40E6696F`'s meaning | **UNKNOWN** | RAM byte; no writer census attempted |
| Copy → verify → parse order in `FUN_405AE02C` | **CONFIRMED** | `EBEE0D96` @`0x405AE058`, `EBFF57D4` @`0x405AE068`, branch @`0x405AE070` |
| Verify is content-binding (stock OK / mod fail) | **PROVISIONAL** | live sequence + the parse accepting V1; no live log of `nFWVerifyState` |
| Verify executes outside the held bare-metal | **PROVISIONAL** | strings `PowerOn Linux`, `bIsLinuxOn`, `WifiInterface_NotifyFromWifi_FWVerifyDone`; IPC `0xFC000200`; shared `0x413Cxxxx` |
| Verify algorithm/keys/input region | **UNKNOWN** | not in APP/UPD/PA-0; candidate home = Linux rootfs `[0x86C3D20,0x8FD2820)` (compressed) |
| Verify before version gate | **CONFIRMED** | `0x40498EA8` vs `0x40498ED0`, guard `1A000005` |
| Mod never reached the version compare | **PROVISIONAL** | UI fail text appeared where the confirm was expected + 20 s staging; owner observation, not a log |
| No "corrupt" string in the update path | **CONFIRMED (bounded)** | census over APP/UPD/container plaintext; compressed rootfs excluded |

---

## 9. Reproduction, mutants and the next experiment

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research

.venv/bin/python3 scripts/disassembly/t404_gate_map.py            # 100 checks, exit 0
.venv/bin/python3 scripts/disassembly/t404_gate_map.py --self-test # + 7/7 mutants
shasum -a 256 scripts/disassembly/t404_gate_map.py
```

`--self-test` mutants (in memory only; each must be caught, or the script exits 1):
flag-offset `movw #0x101F→#0x101E`; flag-base literal `0x40E65950→0x40E65954`;
`cmp r0,#2→#1`; guard `bne→beq` at `0x40498EC0`; verify call target
`0x40583FC0→0x40583FC4`; copy call target `0x401316B8→0x40583FC0`; verify path
literal `H:\FW_TEMP.DAT` base+1. The mod checks re-derive the 7-byte/5-run diff,
the `0x1FC` word and the zero additive sum from bytes (the manifest is never
trusted).

**Single best next experiment (needs owner approval to materialize a component):**
carve the container's SquashFS **`[0x86C3D20, 0x8FD2820)`** (inside rawC P9) into
a scratch workspace and `unsquashfs` it; then find the code behind
`WifiInterface_FWVerifyStart` (search for `pure_fw`, `ota_fw`, `FWVerify`,
`verify`, the IPC channel `0xFC000200`, RSA/big-int/SHA code and public-key
material). That decides H1 vs H2 vs H4 and whether any modified container can
pass. H13 and everything already validated are unaffected; nothing is flashed.

---

## 10. Blind spots (scoped)

1. The verifier's code is **not held in plaintext**; the Linux rootfs is gzip
   SquashFS and was not decompressed here.
2. The exact on-screen English is owner-reported; the code-visible strings are
   those listed in §2.2.
3. "0 callers" and literal-pool scans are lower bounds: computed/indirect
   dispatch, `movw/movt` pairs and the unindexed remainder of the APP are blind
   spots.
4. The live failure *step* is inferred from the UI text and timing; no session
   log of `nFWVerifyState` exists.
5. The PA-0 window is page 0 only; the rest of ROM is not held.

*Offline, read-only. Report defects; do not fix. The lead owns canonical grades
and the Linear record.*
