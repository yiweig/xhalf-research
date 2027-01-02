# Built-in Rescue Entry Study — Lead Synthesis & Final Recommendation (Rev 2, Post-T-516 Critique)

**Date:** 2027-01-02  
**Author:** Acting research lead  
**Scope:** Tier 0 offline study only. Frozen `T-510` RAW Stage-1 plan (`e482b4aa9285f34c5b303cd25bc733e173de06ff`, `T-511` `CONVERTED READY` @ `5325e7b`) and signed image (`239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0`) remain **untouched under HOLD**. No image built; no camera/card/USB/UART work performed.

**Evidence Base (all offline, hash-gated, deterministic):**
- Part 1: `research/recovery/T-512-spboot-recovery-feasibility.md` + `scripts/disassembly/t512_spboot_recovery_check.py` (`38 PASS, 0 FAIL`)
- Part 2: `research/recovery/T-513-rescue-entry-designs.md` + `scripts/disassembly/t513_rescue_designs_check.py` (`37 PASS, 0 FAIL`)
- Part 3: `research/recovery/T-514-forced-load-and-interrupted-flash.md` + `scripts/disassembly/t514_side_questions_check.py` (`29 PASS, 0 FAIL`)
- Independent fresh-code validation of Parts 1 & 2: `research/validation/T-515-rescue-entry-validation.md` + `tests/t515-rescue-entry-validation.py` (**`PASS WITH CORRECTIONS`**, `33 PASS, 0 FAIL` incl. 12/12 address/base/bit/byte mutants; zero imports from analyst scripts or `flash_gate.py`).
- Plan-critic review: `research/critiques/2027-01-02-t516-rescue-entry-recommendation-critique.md` (Round 1 `EDITS REQUIRED`, `E1`–`E4` + `N1`–`N5` — all accepted and resolved below; see §7 Written Dispositions).

---

## Plain "What was NOT emulated or tested"

- **Zero hardware, UART, SD, USB, NAND, GPIO, RTC, watchdog, or flash tests were executed.** All results come from static disassembly and CPU-only Unicorn 2.1.4 emulation (with MMIO/CP15/printf/OS-lock hooks).
- **Live `uartld` reliability over 14.9 MB (`~21.6 min` raw wire / `~22.6+ min` for 29 verified chunks with 2 s idle exits @ 115200 8N1):** UART0 hardware RX FIFO depth, host USB-serial jitter, and RX overrun margin are untested on silicon (`PROVISIONAL`).
- **Live full-OS boot under the 3-field RAM-only override (`[0x3F00000C]=0x01000000`, `[0x3F00C530]=0x01000000`, `[0x3F000044]=0x0000`):** Verified in Unicorn through Entry Verifier + all 5 `thrMboot` stages + Hook 3 final check (0 NAND reads) and whole-APP pool census, but full ThreadX/LCD/SD/updater boot after `thrMboot` was not emulated or run live (`PROVISIONAL`).
- **Design C pre-APP GPIO clock-gating & pad state at `0x40000340` (`PROVISIONAL`):** `L1[0x100]` maps `[0x10000000, 0x10100000)` (`CONFIRMED`), and UPD's own `0x4006573C` reads `[0x1000903C]`/`[0x1000A10C]` without prior GPIO init (`CONFIRMED`). However, `T-515` (`P2-08`) proved PA-0+UPD leave `[0x10000060..6C] = (0x07, 0x088B0045, 0x00010000, 0x00000200)` while APP adds extra clock-enable bits (`[0x64]+=0x8000E112`, `[0x68]+=0x018C4220`, `[0x6C]+=0x000001F0`), and `standby_ex.c` brackets `[0x10009030..]` in bit 22 (`0x400000`). Whether reading `[0x1000903C]` or `[0x1000A10E]` at `0x40000340` reads valid pull-ups, reads `0x00`, or bus-hangs on physical silicon is **unproven** (`PROVISIONAL`).
- **Design B live `[0x1000003C]=1` reset & `RTC[0x48..0x49]` retention (`PROVISIONAL`):** Never executed on silicon; PA-0 `[0x10000838]` reset-arm routing, CodeSentry clearing on reset, and battery-backed `RTC[0x48..0x49]` retention are unproven live.
- **PA-0 direct vs UPD first-stage boot model hardware defaults (`PROVISIONAL` / `INCONCLUSIVE`):** Under PA-0 direct boot (favored on this unit by live `+0x1C=0xE38400` and Dec-30 `3VNAND0\ncksum: da0e != 8e05` with zero UPD banner), CodeSentry and HW timer ch3 are off at `SPBoot>` by hardware reset default (`PROVISIONAL`, supported empirically by Dec-30 sitting cleanly at `SPBoot>`). Under the UPD first-stage model, T-465 `VBAR=0x40000000` IRQ safety remains `INCONCLUSIVE` (GIC IDs `>= 224` and FIQ unmodelled).
- **CodeSentry (`0x10015000`) live silicon AXI fault/disarm behavior, BootROM `>= 0x10000`, and indirect `blx reg` callers** remain `UNKNOWN` / `PROVISIONAL`.

---

## 1. Is Recovery from `SPBoot>` Feasible?

- **Verdict:** **CONDITIONAL YES** from **Context 1 (Entry-Verifier Entry — Designs B & C)**; **NO** from **Context 2 (Post-Handoff `thrMboot` Entry — Design A)** (`CONFIRMED` static + Unicorn 2.1.4 + Dec-30 live precedent for Context-1 `SPBoot>`/`w l`/`cachef`/`j 0x40000200`/stock SD revert).
- **What Context 1 recovery hinges on:**
  1. **Clean pre-APP state (split by boot model):**
     - *Under PA-0 direct boot (favored on this unit by `+0x1C=0xE38400` and Dec-30 `3VNAND0\ncksum: da0e != 8e05` with zero UPD output):* `L1[0]=0x3F006001` maps PA-0, `VBAR=0` (PA-0 null-table IRQ handler `0x1540` active with peripheral IRQs masked), SRAM header/driver-ctx/`.data`/`0x40E37C00` intact (`CONFIRMED`); CodeSentry and HW timer ch3 are off by hardware reset default (`PROVISIONAL`, empirically supported by Dec-30; PA-0 skips `0x2D0..0x30C` on `[0x10000838]==0`).
     - *Under UPD first-stage boot:* `L1[0]=0x0001D406` maps PA-0, UPD explicitly disarms CodeSentry (`0x400874E8(0)` at `0x4000F1C8`), clears all 16 timer channels (`0x4007A840`), and quiesces GIC IDs 0..223 (`CONFIRMED`), while `VBAR=0x40000000` leaves IRQ safety for IDs `>= 224`/FIQ `INCONCLUSIVE` (T-465).
  2. **Loading clean code into DRAM:** For small known mods, `w l` edits (Dec-30 method); for arbitrary bad NAND APP, chunked `uartld` (`0xBCD4`, 2 s idle exit, no RX error check, infinite 0-byte wait, `~21.6 min` raw wire / `~22.6+ min` for 29 verified 512 KiB chunks @ 115200 8N1) verified per chunk with PA-0 `chksum` (`0xB2F4`, 32-bit LE word sum) (`CONFIRMED` algorithm; `PROVISIONAL` live throughput/overrun). PA-0 `0xD814` has 0 flash-writing commands; `loadfw` stays struck.
  3. **Preventing NAND overwrite (`CONFIRMED` in Unicorn, `PROVISIONAL` live full-OS):** Stock `blkSize = 0x40000` causes **both** Entry Verifier (`0x40000338`) and `thrMboot` Hook 2 (`0x40029E04`) to re-read sectors `>= 0x200` from NAND, overwriting uploaded stock RAM. Applying the 3-field RAM-only override — `w l 0x3f00000c 0x01000000`, `w l 0x3f00c530 0x01000000`, `w h 0x3f000044 0x0000` — forces 0 NAND reads and passes all 6 stages + Hook 3 final check (`0x0000 == 0x0000`).
  4. **Allowing stock SD reinstall (split grade):** Patching RAM `V3` (`0x40486228: 0xE3530006 -> 0xE3530000`, Stage-29 sum `0x40000BA4: 0x9677 -> 0x9671`) and `V3`-gated genuine stock `FPUPDATE.DAT` menu reinstall are `CONFIRMED` (T-515 `P1-04` + T-500 live revert); the **end-to-end chain** (`14.9 MB uartld` + 3-field RAM-only override + `cachef` + `j 0x40000200` -> stock UI -> `CardUpdate`) is **`PROVISIONAL`** (never run live; Unicorn stopped at Hook 3).
- **Why Context 2 (`thrMboot`) is NO (`CONFIRMED`):** APP startup unconditionally unmaps `L1[0]` (`0x40003B34 bl 0x40001840`), so direct `blx 0x31D8` immediately Prefetch-Aborts. Even with a teardown stub, UART0 RX ISR IRQ 35 (`0x4002A468`) steals RX bytes, Tick IRQ 29 preempts, CodeSentry arms TWO write-protect regions (`[0x40001820, 0x40D5D7C0)` & `[0x40000000, 0x40000954)`, correcting T-364) at `0x4000F310` before `0x4000F35C`, accept tail already overwrote `[0x3F000000, 0x3F000674)` and zeroed `[0x40E37C00, 0x40E68880)`, `.data` is dirty, and `thrMboot`'s stack is only `0x700` B.

---

## 2. Three Designs Side by Side (and Pick)

| Dimension | Design A (`thrMboot -> 0x31D8`) | Design B (One-shot `RTC[0x48..0x49]` + `[0x1000003C]=1`) | Design C (Held `PLAYBACK + SHUTTER S2` ≥ 199 ms) |
|---|---|---|---|
| **Verdict** | **DROP (`CONFIRMED`)** | **Secondary (`PROVISIONAL`)** | **Best technical design (`PROVISIONAL`), but NOT worth flashing before `T-510`** |
| **Entry context** | Context 2 (`NO`) | Context 1 (`CONDITIONAL YES`) | Context 1 (`CONDITIONAL YES`) |
| **Failures covered** | Stage/final sums only (unrecoverable) | Stage/final sums (+ pre-`DEAD>` crash w/ B+ `0x4000214C`); **misses hangs** | **All 4 software brick classes:** stage sums, `+0x44`, crash before UI, **hang before UI** |
| **Cannot cover** | Crashes, hangs, interrupted flash, clean recovery | Hangs before UI, post-`DEAD>` crashes, UPD/verifier damage | UPD/verifier damage, own stub bug |
| **Bytes changed (all `<0x20000`)** | A2: 40 B (`0xF270..F294`, `0xF35C`) | 120 B across 4 spans (`0x340`, `0x6C8..71C`, `0xF270..F28C`, `0xF33C`; B+ `+4 B` at `0x214C`) | **84 B across 2 spans** (`0x340`, `0x6C8..718`), **0 `thrMboot` edits** |
| **Cave / sums / `+0x42` / `+0x44`** | Dead sentinel arm; 0 stage sums, `+0x44` stock, `+0x42->0x38BE` | Stock non-zero `[0x400006C8,0x40000724)`; 0 stage sums, `+0x44` stock, `+0x42->0x383F` | Stock non-zero `[0x400006C8,0x40000724)`; 0 stage sums, `+0x44` stock, `+0x42->0x3137` |
| **Normal-boot delta** | 0 insns | ~45 insns + PA-0 `0xAC4C(0x48)` RTC bridge poll (unconditionally clocked pre-APP via PA-0 cold-boot `0x0DC8 -> 0xAEA4 -> 0xAEB0 bl 0xAC4C(0x59)`) | **6 insns, 1 MMIO load (`[0x1000903C]`), 0 stack writes, 0 PA-0 calls** |
| **`flash_gate.py`** | Exit `3` `INCONCLUSIVE` (`MODEL_BASIS`) | Exit `3` `INCONCLUSIVE` (`MODEL_BASIS`) | Exit `3` `INCONCLUSIVE` (`MODEL_BASIS`) |
| **Primary live risk** | Unrecoverable Context 2 | Unproven `[0x1000003C]=1` reset & `RTC[0x48..49]` retention (RTC survives manual power-cycle); runs pre-Stage-9 | Unproven pre-APP clock-gating of `[0x1000903C]`/`[0x1000A10E]` at `0x40000340` (`T-515 P2-08`); runs pre-Stage-9 |

**Pick:** **"None" before `T-510`** (not worth the added pre-Stage-9 boot risk for a shutter-only mod). If we later build complex Stage-2 mods that touch the boot-to-UI path, **Design C** is the best technical architecture *if* pre-APP GPIO clock-readiness is resolved first, with **Design B** as fallback (noting Design B's PA-0 `0xAC4C` RTC bridge is already unconditionally clocked and exercised on cold boot via PA-0 `0x0DC8 -> 0xAEA4 -> 0xAEB0 bl 0xAC4C(0x59)`, avoiding the GPIO clock-gate hazard, though it misses hangs).

---

## 3. Side Questions Summary (Part 3, T-514 — Analysis Only)

1. **Forced NAND load failure (`T-486` E4):**
   - *Window A* (PA-0 `0x5040` fails both header copies before `0x1B68`): reaches `SPBoot>`, **but DRAM is uninitialized and unmapped (`TTBCR=0x22`, `N=2/PD1=1`)** — touching `>=0x40000000` Data-Aborts into `DEAD>` unless `DRAMPAR3` is uploaded to SRAM and `rampara` run (`CONFIRMED`).
   - *Window B* (PA-0 `0x5208` fails after `0x1B68`): reaches `SPBoot>` with DRAM/header/ctx ready, `L1[0]` mapped, safe PA-0 null-table VBAR. Watchdog hazard if `RTC[0x53]&0xF != 0`: `0xAF1C -> 0x2CEC` arms HW timer ch3 (`0x6977` = 1 ms prescaler) for `0..15 s`, disarmable immediately with `w b 0x10000a30 0` (`CONFIRMED` static / `PROVISIONAL` live).
   - *Window C* (after UPD boots, during UPD's NAND read of APP `0x4000F270`): **does NOT reach `SPBoot>`** (UPD has 0 refs to `0x31D8`); returns `1` leaving UPD `cmd>` + USB ISP running (`CONFIRMED`).
2. **Interrupted flash (`Setup_FwUpgradeProcess` `0x40485D00` -> `CardUpdate` `0x405EFDDC`):**
   - UPD `[0x200, 0xA2C00)` is never touched; FW2 is skipped (`CONFIRMED`).
   - The updater sets a built-in **`damage FW1 checksum1` guard (`+0x42 = old_c1 + 2`)** across Phases 3–10a while backing up 21 HDR3 calibration/user files (`COLD.BIN`, `DEFTPXL*`, etc.) to **volatile RAMDisk `H:/IBACKUP`**, formatting Disks A/B/C, erasing-then-writing FW1 blocks 0..56 bottom-to-top in-place (`op-6`), writing Disks A/B/`rawC`, restoring HDR3, and finally restoring `+0x42` (`op-3`, backup copy `phase^1` before active `phase`) (`CONFIRMED`).
   - **Reachability vs hazard:** Under **PA-0 direct boot**, Phases 3–10a interruptions fail `+0x42` -> Window B `SPBoot>`; under **UPD `:DEF_FW*`**, `+0x42` mismatch stops in UPD `cmd>` (not `SPBoot>`); under **`:MB_FW1`** (which skips `+0x42`), Stage 9 covers only 9/57 blocks, leaving 48 blocks vulnerable to `thrMboot` `0x4000F290` `b .` hang. **Critical severe hazard (both models):** any mid-burn power cut after Phase 4 (Disk A/B format) **permanently wipes the 21 per-camera calibration files** sitting only in volatile `H:/IBACKUP`, even if `SPBoot>` is reachable (`CONFIRMED`).

---

## 4. Added Boot-Code Risk vs Risk Removed ("Not Worth It" Evaluation)

**Verdict for `T-510`: NOT WORTH IT — added risk is LARGER than risk removed.**
- **Risk added by Design C or B:** Both edit `0x40000340` (`MODEL_BASIS`, `flash_gate.py` exit `3` `INCONCLUSIVE`), executing on **every cold boot BEFORE Stage-9 verification and BEFORE `SPBoot>`**. Any bug or unclocked-bus stall at `0x40000340` bricks the camera *ahead* of `SPBoot>` — worse than a Stage-9 failure and outside Dec-30 UART rescue.
  - For Design C specifically, `T-515` (`P2-08`) proved a **catch-22** on a sealed healthy camera: booted-APP PTP cannot verify pre-APP clock-gating of `[0x1000903C]`/`[0x1000A10E]`, and you cannot enter pre-APP `SPBoot>` on a healthy stock camera to run Step 0 without first risking/forcing a failure.
  - For Design B, `[0x1000003C]=1` and `RTC[0x48..0x49]` are unproven live, and Design B misses hangs before UI.
- **Risk removed for `T-510`:** Near-zero incremental value. Frozen `T-510` (`239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0`, `282` B / `10` diff runs: live-proven `V1` `0x400009A0` + `V3` `0x40486228`, `RAW-1..RAW-2` in `ViewCB_RawData` `0x4049F1D8/E8`, `RAW-3..RAW-5` in raw saver `0x4051F254/450/604`, Stage-29 sum `0x40000BA4`, `0x1FC`, and 256-B RSA signature) has **zero boot-path code edits** (`flash_gate.py` exit `0` `VERDICT: PASS`), zero cave, and zero `.bss`. All 5 RAW words execute **only after UI boot when the shutter is pressed** — so if shutter capture ever crashed, power-cycling without pressing shutter reaches the stock menu and reverts via `V3`. Its only residual "NEITHER" risk is a physical NAND write glitch in a checked band or `+0x44` commit failure (same Stage-29 flash class already proven live in `T-500`), while mid-burn power cuts remain guarded by `CardUpdate`'s `+0x42` transaction guard on the favored PA-0 direct boot path (subject to T-514's boot-model split and the volatile `H:/IBACKUP` 21-file calibration-loss hazard after Phase 4 — which neither Design B nor Design C can prevent!).

---

## 5. How to Test an Entry on Purpose on an Otherwise Stock Image (and If the Test Fails)

*(Only if the owner later decides to build and validate Design C or B before complex Stage-2 boot/cave mods.)*
- **Test image:** Stock `2.00` + **`V1` (`0x400009A0`) + `V3` (`0x40486228 -> 0xE3530000`, Stage-29 `0x9677 -> 0x9671`)** (mandatory per `T-515` Correction #2 so stock menu installs it and reverts on false-negative!) + Design C (or B), zero other mods, fresh Unicorn + `flash_gate.py` (`INCONCLUSIVE` closed by fresh-code proof).
- **Design C test sequence:** (1) Normal cold boot (no buttons) -> stock UI; (2) Single-button holds (`PLAYBACK` alone, `SHUTTER S2` alone) -> stock UI; (3) Bench UART attached (115200 8N1), hold `PLAYBACK + SHUTTER S2` ~0.5 s at power-on -> confirm `SPBoot>`, release buttons, type `j 0x40000200` -> stock UI -> menu-revert to genuine stock `2.00.06` via `V3`.
- **If the Design C test fails:**
  - *False-negative (chord doesn't trigger):* Not a brick -> boots stock UI -> menu-revert via `V3`.
  - *False-positive (register reads `0x00` -> enters `SPBoot>` on every boot):* Not a brick, but requires opening camera + UART (`w l 0x40000340 0xeb000135; cachef; j 0x40000200` -> stock UI -> `V3` menu revert; sound because `0x40000340 < 0x20000` is outside all 6 stage sums and `+0x44`, `0x40000200` never re-checks `+0x42`, and `V3` is already flashed in the test image).
  - *Bus-hang / abort inside the 6-instruction pre-Stage-9 stub (unclocked `[0x1000903C]` stall or encoding defect):* **UNRECOVERABLE BRICK before `SPBoot>`** (no Dec-30 UART rescue, no H13).
- **Design B test sequence & explicit scope gap:** Normal cold boot -> stock UI; setting `RTC[0x48..0x49]=(0xA5,0x5A)` on a sealed healthy camera requires a new **Tier-3 H12 PTP ARM payload** calling `0x40057484` over the `[0x10000980..0x1000098C]` RTC bridge (UART `rtcreg` is unreachable without already being at `SPBoot>`), followed by manual power-cycle -> confirm `SPBoot>` opens and clears `RTC[0x48..0x49]` -> `j 0x40000200` -> stock UI -> menu-revert via `V3`. **Important scope limit:** that test exercises **only** RTC retention + the entry-verifier receiver (`0x40000340 -> 0x400006C8`) and leaves the `thrMboot` trigger (`0x4000F270`/`0x4000F33C`), `0x40057484` on-failure path, and `[0x1000003C]=1` warm-reset/CodeSentry clearing **untested live** (proving the full trigger live would require intentionally flashing a deliberate Stage-29 sum mismatch, which bricks the camera if `[0x1000003C]=1` + RTC retention fail together). Failure in `0x40000340`/`0x400006C8` bricks before `SPBoot>`; failure of `[0x1000003C]=1` alone still enters `SPBoot>` on manual power-cycle if `RTC[0x48..0x49]` survived.

---

## 6. Recommendation

**Proceed with RAW Stage-1 flash FIRST as planned (`T-510` frozen package `e482b4aa9285f34c5b303cd25bc733e173de06ff`, signed image `239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0`, `T-511` `CONVERTED READY` @ `5325e7b`, `flash_gate.py` exit `0` `PASS`) — do NOT flash a rescue entry first, and do NOT bundle a rescue entry into the Stage-1 RAW image.**

- Keeps zero pre-Stage-9 boot-code edits (`0x40000340` untouched), avoids Design C's unresolvable pre-APP clock-gate catch-22 on a sealed camera, and reuses the already-signed, freshly validated, critic-approved `T-510` package.
- **Actionable Stage-2 options (after Stage-1 `.RAW` captures are in hand):**
  1. **Preferred:** Keep Stage 2's `.DNG` writer & UI toggle strictly off the boot-to-UI path (only executing on shutter/menu interaction, preserving `flash_gate.py` exit `0` / zero boot-code risk).
  2. **If Stage 2 must touch boot-to-UI code:** Map the exact `[0x10000064..0x6C]` bit controlling Group 0 (`0x1000903C`) / Group 5 (`0x1000A10E`) offline from APP clock/peripheral HAL to close Design C's clock-gate question cleanly (or verify live if ever at Context-1 `SPBoot>`), or fall back to Design B (whose `0xAC4C` RTC bridge is already cold-boot clocked by PA-0 `0x0DC8 -> 0xAEA4 -> 0xAEB0`).

---

## 7. Written Dispositions on T-516 Plan-Critic Review (`9a1ad7e0…`)

| ID | Disposition | How Addressed in Rev 2 |
|---|---|---|
| `E1` | **Accepted & Fixed** | Split §1 bullet 1 explicitly into PA-0 direct boot (favored on this unit) vs UPD first-stage boot (with T-465 `VBAR=0x40000000` `INCONCLUSIVE` caveat); added T-514 boot-model split and severe volatile `H:/IBACKUP` 21-file calibration-loss hazard in §3 and §4. |
| `E2` | **Accepted & Fixed** | Corrected PA-0 cold-boot RTC read citation to `0x0DC8 -> 0xAEA4 -> 0xAEB0 bl 0xAC4C(0x59)` in §2 & §6; stated Design B test scope gap (receiver + RTC retention only; `0x4000F270`/`0x40057484`/`[0x1000003C]=1` untested live) and Tier-3 H12 PTP payload requirement in §5. |
| `E3` | **Accepted & Fixed** | Listed exact frozen `T-510` 282-B / 10-run scope (`V1`, `V3`, `RAW-1..2` in `ViewCB_RawData`, `RAW-3..5` in `0x4051F210`, Stage-29 sum, `0x1FC`, 256-B RSA sig) in §4. |
| `E4` | **Accepted & Fixed** | Split §1 bullet 4 cleanly into `CONFIRMED` (`V3` bytes/delta + T-500 menu reinstall) vs `PROVISIONAL` (end-to-end 14.9 MB `uartld` + 3-field RAM-only override -> UI -> `CardUpdate`). |
| `N1`–`N5` | **All Accepted & Applied** | Added actionable Stage-2 options (§6), Design C false-positive escape rationale (§5), `~21.6 min` raw / `~22.6+ min` chunked `uartld` timing (§1), full 64-hex SHA + `T-511` `CONVERTED READY` citation (header/§4/§6), and 2-line `T-515` errata cross-links at the top of `T-512` and `T-513`. |
