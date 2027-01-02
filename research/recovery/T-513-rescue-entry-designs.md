# T-513 — Built-in Rescue Entry Study, Part 2: Side-by-Side Design Comparison (Designs A, B, and C)

**Task:** T-513 (Linear `XHF-771`, Tier 0 offline read-only static analysis + Unicorn 2.1.4 CPU emulation).  
**Date:** 2027-01-02.  
**Validation errata (per `T-515` fresh-code validation, `research/validation/T-515-rescue-entry-validation.md`):** (1) In §6.4 Step 0, a booted-APP PTP peek does not prove pre-APP clock-gating at `0x40000340` (`P2-08`: APP enables extra `[0x10000064..6C]` bits); (2) in §6.4 Step 1, any stock-test image must include `V1+V3` (`0x40486228 -> 0xE3530000`, Stage-29 `0x9677 -> 0x9671`) for menu install/revert; (3) in §5.1, `0x6977` is the 1 kHz (1 ms) timer prescaler `26,999 = (27 MHz / 1000) - 1` (per `T-514`), not an unlock magic.  
**Predecessor:** T-512 (`research/recovery/T-512-spboot-recovery-feasibility.md`, Part 1), which proved **Context 1 (Entry-Verifier Entry) = CONDITIONAL YES** and **Context 2 (Post-Handoff `thrMboot` Entry) = NO**.  
**Scope:** Offline, read-only analysis of the 4 hash-pinned Fujifilm X half (`X-HF1`) `2.00` firmware files. No Linear writes, no `firmware/` edits, no image builds on disk, no live camera/UART/USB/SD operations.

---

## 0. Executive Side-by-Side Comparison & Preliminary Pick

| Dimension | Design A (`thrMboot` → `0x31D8`) | Design B (One-shot RTC flag + warm reset → Verifier `0x31D8`) | Design C (Held 2-button chord at power-on → Verifier `0x31D8`) |
|---|---|---|---|
| **Entry Context (T-512)** | **Context 2 (`NO`)** — post-handoff, dirty RAM/MMU/IRQs/CodeSentry | **Context 1 (`CONDITIONAL YES`)** — clean pre-APP state | **Context 1 (`CONDITIONAL YES`)** — clean pre-APP state |
| **Overall Verdict** | **DROP / REJECT (`CONFIRMED`)** | **VIABLE SECONDARY (`PROVISIONAL`)** — depends on unproven `[0x1000003C]=1` reset & RTC scratch retention; misses hangs | **PRELIMINARY PICK (`PROVISIONAL` pending 1 live GPIO read)** — broadest coverage, smallest footprint, zero `thrMboot` edits |
| **Stage 11/23/28/29/32 & `+0x44` fails** | A1 crashes (`PABT`); A2 reaches dirty Context 2 (unrecoverable cleanly) | **YES** (clean Context 1) | **YES** (hold chord at next power-on → clean Context 1) |
| **Crash before UI (UNDEF/DABT/PABT)** | **NO** | Base B: **NO**; Extended B+ (hook `0x4000214C`): **YES** (pre-`DEAD>` crashes only) | **YES** (power-cycle holding chord → clean Context 1) |
| **Hang before UI (infinite loop/deadlock)** | **NO** | **NO** (never reaches reset stub) | **YES** (power-cycle holding chord → clean Context 1) |
| **Interrupted flash (corrupted NAND APP)** | **NO** | **NO** (if verifier/UPD damaged; stock stage-9 mismatch already enters `SPBoot>`) | **NO** (if verifier/UPD damaged; stock stage-9 mismatch already enters `SPBoot>`) |
| **Exact patch footprint (all `< 0x20000`)** | A2: 40 B (`0x4000F270..0x4000F294`, `0x4000F35C`); 31 diff B | B: 120 B (4 spans: `0x340`, `0x6C8..0x71C`, `0xF270..0xF28C`, `0xF33C`); 113 diff B. B+: +4 B (`0x214C`) | **84 B** (2 spans: `0x340`, `0x6C8..0x718`); 76 diff B. **Zero `thrMboot` edits** |
| **Stage sums / `+0x44` / `+0x42` changed?** | 0 stage sums, `+0x44` unchanged (`0x3FA3`), `+0x42` changes | 0 stage sums, `+0x44` unchanged (`0x3FA3`), `+0x42` changes | 0 stage sums, `+0x44` unchanged (`0x3FA3`), `+0x42` changes |
| **Extra code run on EVERY normal boot** | **0 instructions** | ~45 instructions (calls PA-0 `0xAC4C` RTC bridge poll on every boot) | **6 instructions, 1 MMIO byte load** (`[0x1000903C]`), **0 stack writes, 0 PA-0 calls** |
| **`flash_gate.py` (in-memory)** | Exit `3` `INCONCLUSIVE` (`MODEL_BASIS` only; 0 blank, 0 overwritten) | Exit `3` `INCONCLUSIVE` (`MODEL_BASIS` only; 0 blank, 0 overwritten) | Exit `3` `INCONCLUSIVE` (`MODEL_BASIS` only; 0 blank, 0 overwritten) |
| **Key unverified live-silicon dependency** | Context 2 teardown + live CodeSentry disarm + DMA/CPU1 quiesce (blocked) | `[0x1000003C]=1` reset semantics + `RTC[0x48..0x49]` retention (`PROVISIONAL`) | Reset-default pad state of `[0x1000903C].b5` (PLAYBACK) & `[0x1000A10E].b1` (SHUTTER S2) at `0x40000338` (`PROVISIONAL`) |

**Preliminary Pick: Design C (2-button power-on chord `PLAYBACK + SHUTTER S2` held ≥ 199 ms at `0x40000340` → unreachable stock cave `[0x400006C8, 0x40000718)`).**
- **Why Design C wins:** (1) It is the **only** design that covers **all four** software brick classes — failed stage sums, failed final sum (`+0x44`), crash before UI (e.g., Dec-30 Boot 1), AND hang/deadlock before UI — because it runs *before* any modded code above `0x20000`, `.bss` zeroing, ThreadX, or CodeSentry executes. (2) It lands in **Context 1** (the exact Dec-30 live-proven state). (3) On a normal boot it adds only **6 ARM32 instructions**, 1 byte load, 0 stack writes, and 0 calls into PA-0. (4) It never touches `thrMboot` and changes zero stage sums and zero `+0x44` bytes. (5) Even if a future bug in a modded APP hangs silently before UI, Design C still opens `SPBoot>` on the very next power-on — whereas Design B requires the broken APP itself to reach a failure hook and successfully warm-reset.
- **Mandatory pre-flash gate for Design C (before ever building/flashing):** Confirm on live hardware (via a read-only peek from an existing PTP/UART session) that `[0x1000903C]` bit 5 (`PLAYBACK`) reads `1` released / `0` held and `[0x1000A10E]` bit 1 (`SHUTTER S2`) reads `1` released / `0` held (and neither register reads clock-gated `0x00` at pre-APP boot time). If live silicon ever showed `[0x1000903C]` or `[0x1000A10E]` clock-gated at `0x40000338`, Design B (`RTC[0x48..0x49]` + `[0x1000003C]=1`) is the clean fallback (which also survives a manual power-cycle even if `[0x1000003C]=1` fails to warm-reset).

---

## 1. What was NOT emulated or tested

- **No live camera, UART, SD, USB, NAND, GPIO, RTC, or flash execution was performed.** All results rest on offline static disassembly + Unicorn 2.1.4 CPU emulation of the four hash-pinned files.
- **Live GPIO pad/clock state at `0x40000338` (Design C — `PROVISIONAL`):** Static evidence proves UPD's own pre-APP button-scan loop (`0x40000BA8 → 0x4006573C`) reads Group 0 `[0x1000903C]` and Group 5 `[0x1000A10C]` directly with zero prior GPIO init, and APP never configures Group 0 pin 5 or Group 5 pin 16 (`SNAP1`) via its GPIO HAL (and only configures Group 5 pin 17 `SNAP2` *after* `PreBoot` has already read it). **However, live silicon reset-default clock gating, external pull-up voltages, and exact bit values of `[0x1000903C]` and `[0x1000A10E]` at the exact moment `0x40000338` runs were NOT measured on hardware.** If either bus were clock-gated and returned `0x00` at `0x40000338`, an active-LOW test would false-trigger into `SPBoot>` on every boot (recoverable from `SPBoot>` via `w l 0x40000340 0xeb000135; cachef; j 0x40000200`, not a brick, but unacceptable without pre-checking).
- **`[0x1000003C] = 1` hardware reset semantics (Design B — `PROVISIONAL`):** All 4 firmware stores immediately follow `printf("reboot\n")` and 0 loads exist across PA-0/UPD/APP, but `[0x1000003C]=1` has NEVER been executed on this camera. Whether it triggers a full chip reset, which PA-0 arm (`[0x10000838]==0` vs `!=0`) it enters, and whether it clears CodeSentry are unproven on live silicon.
- **Internal RTC scratch retention of `RTC[0x48..0x49]` (Design B — `PROVISIONAL`):** APP's own `0x40028584`/`0x40028608` driver explicitly maps offsets `6..25` to `RTC[0x40..0x53]` (and PA-0 `0xAF00`/`0xAF1C` uses `RTC[0x53]` live), with 0 writers to `0x40..0x52` in PA-0/UPD/APP, but live retention of `RTC[0x48..0x49]` across `[0x1000003C]=1` and across cold battery-in power-cycles was NOT tested on silicon.
- **Unicorn 2.1.4 hardware mocks:** Inside Unicorn, the internal RTC bridge `[0x10000980..0x1000098C]` (Design B) and `mrrc p15, #0, ..., c14` CNTPCT counter (Design C) were modeled via hooks; real CP15 timers, MMU/caches, GIC, DMA, and full-OS boot were NOT simulated.
- **Indirect / computed-address callers & BootROM `>= 0x10000`:** Direct-branch and literal-pool scans (RTC write census, GPIO HAL census, `[0x10001300..0x100013FF]` census, `[0x3F008000, 0x3F00C000)` SRAM scan) cannot see indirect `blx reg` calls or BootROM code above the composed 64 KB PA-0 page (`UNKNOWN`).

---

## 2. Provenance & Verification Script

All four primary inputs are hash-gated fail-closed (exit `2` on any mismatch) in `scripts/disassembly/t513_rescue_designs_check.py`:

| Input | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| APP (`2.00`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD (`2.00`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| PA-0 page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 (`0x10000`) | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

- **Address spaces:** APP and UPD link at `VA = 0x40000000 + file_offset`; PA-0 uses `VA = PA = file_offset`. All ranges are end-exclusive `[start, end)`.
- **Checker:** `.venv/bin/python3 -B scripts/disassembly/t513_rescue_designs_check.py` (Python 3.14, Capstone 5.0.7, Unicorn 2.1.4) → **`SUMMARY: 37 PASS, 0 FAIL`**, exit `0`, two consecutive runs byte-identical (`diff -q` clean).

---

## 3. Shared Pre-APP Hook Architecture (Designs B & C)

Both Design B and Design C share an identical, ultra-clean Context-1 entry hook inside the APP entry verifier (`0x40000338`):
- **Hook site (`CONFIRMED`, Check `B-09`):** `0x40000340` (immediately after `0x40000338: ldr r6, =0x40000AD0` and `0x4000033C: push {r0..r4,r7,fp,lr}`). Stock word is `0xEB000135` (`bl 0x4000081C`). Replacing it with `0xEB0000E0` (`bl 0x400006C8`) invokes our rescue check *before* `0x400005E8` (accept tail), so the NAND header `[0x3F000000, 0x3F004000)`, driver ctx `[0x3F00C514, 0x3F00C57C)`, `.data`, and `[0x40E37C00, 0x40E68880)` remain 100% untouched.
- **Unreachable non-zero code cave `[0x400006C8, 0x40000724)` (`CONFIRMED`, Check `B-09`):** Exactly **92 bytes (23 ARM32 words)**, **100% non-zero in stock** (so `flash_gate.py` emits zero `new content in blank space` flags). In APP `[0x40000000, 0x40001000)`, the only incoming branch is `0x40000370: beq 0x400006C8` when `[0x40000B00] == 0`, whereas stock `[0x40000B00] == 6` (`CONFIRMED`; internal branch `0x400006CC → 0x40000710`).
- **Clean `SPBoot>` transfer & normal-boot fallthrough:** Triggered path branches to stock `0x40000788` (`ldr r3, =0x31D8; blx r3`). Normal-boot path tail-branches to stock `0x4000081C` with `lr = 0x40000344` and all callee-saved registers (`r4..r11`, `sp`) preserved.
- **Zero stage-sum / `+0x44` impact:** Both `0x40000340` and `[0x400006C8, 0x40000724)` sit below `0x20000` (outside Stage 9 `[0x20000, ...)` and outside `checksum2` `[0x40000, 0xE38400)`).

---

## 4. Design A — Replace `thrMboot` Failure Loops (`0x4000F290`, `0x4000F35C`) with `0x31D8`

### 4.1 Technical Analysis (`CONFIRMED` Negative — DROP)
- **Variant A1 (minimal direct jump `movw r3, #0x31D8; blx r3` at `0x4000F290`/`0x4000F35C`):** **Immediate Prefetch Abort (`PABT`) at VA `0x000031D8`** (`CONFIRMED`, Checks `A-01`, `A-02`, `A-05` Unicorn 2.1.4). APP startup unconditionally calls `0x40003B34: bl 0x40001840`, which writes `[0x3F004000] = 0` (`L1[0]`) + `TLBIMVA(0)` + `BPIALL` before `tx_kernel_enter → sysAppInit → thrMboot`.
- **Variant A2 (best-effort hardened teardown stub):** Placing a 9-word stub in the unreachable sentinel-equal `reboot` arm `[0x4000F270, 0x4000F294)` plus `b 0x4000F270` at `0x4000F35C`:
  ```text
  0x4000F270: 0xF10C00C0  cpsid if                 ; silence IRQ 35 (UART0 RX) & IRQ 29 (Tick)
  0x4000F274: 0xE3A02000  mov   r2, #0
  0x4000F278: 0xE3A03201  mov   r3, #0x10000000
  0x4000F27C: 0xE5C32A30  strb  r2, [r3, #0xA30]   ; stop HW timer ch3 watchdog
  0x4000F280: 0xEBFFC979  bl    0x4000186C         ; re-map L1[0] = 0x0001D406 + TLBI
  0x4000F284: 0xE3A00000  mov   r0, #0
  0x4000F288: 0xEB006E5C  bl    0x4002AC00         ; disarm CodeSentry (PROVISIONAL live!)
  0x4000F28C: 0xE30331D8  movw  r3, #0x31D8
  0x4000F290: 0xE12FFF33  blx   r3                 ; enter SPBoot>
  0x4000F35C: 0xEAFFFFC3  b     0x4000F270         ; final-sum fail -> same stub
  ```
- **Why EVEN A2 is infeasible (`CONFIRMED`, Checks `A-03`, `A-04`, T-512):**
  1. **Destroyed pre-APP state (T-512):** Accept tail already overwrote `[0x3F000000, 0x3F000674)` (destroying the NAND header), zeroed `[0x40E37C00, 0x40E68880)` (destroying the `0x674`-byte SRAM MMU/DRAMPAR3 source), and mutated `.data`. In-place `w l` cannot recover; even full 14.9 MB `uartld` would require reconstructing `[0x3F000000, 0x3F000200)` from `[0x40000C80, 0x40000E80)` before `j 0x40000200`.
  2. **Thin stack & concurrent RTOS/hardware:** `thrMboot`'s ThreadX stack is only **`0x700` B (1792 B)** (`0x4000F3EC`, Check `A-04`). Concurrent `sysAppInit`, `Cmd`/`Wdg`, active peripherals/DMA, and (by stage 29 / Context 2b) potentially CPU1/Linux (`HceWiFi_LinuxBoot` callers in Stage 29) are not cleanly torn down by `cpsid if`.
  3. **Unproven live CodeSentry disarm (`PROVISIONAL`):** At `0x4000F35C`, `0x4000F310` just armed Regions 0 & 1 with `w_mask=0xFFFF` (Check `A-03`); whether `0x4002AC00(0)` cleanly disarms silicon without side effects is unproven live.

### 4.2 Required 6-Item Matrix — Design A
1. **Failures covered:** Strictly failed stage sums (stages 11/23/28/29/32) and failed final sum (`+0x44`) — *only in theory* (A1 crashes; A2 lands in unrecoverable Context 2).
2. **What it CANNOT cover:** Crash before UI (UNDEF/DABT/PABT), hang before UI (infinite loop/deadlock), stage-9 failure (already stock), interrupted flash — and cannot cleanly recover even the failures it catches.
3. **Exact bytes changed and where:** `[0x4000F270, 0x4000F294)` (36 B) + `[0x4000F35C, 0x4000F360)` (4 B) = 40 B span (31 diff B; `< 0x20000`). **0 stage sums changed**, `+0x44` unchanged (`0x3FA3`), `+0x42` changes (`0x3828 → 0x38BE`), container `0x1FC` changes. No extra cave needed (fits in dead sentinel-equal arm).
4. **Normal-boot delta & brick risk:** **0 extra instructions executed on a normal boot** (only advantage of Design A). A bug inside the patch only triggers after a checksum mismatch is already hit.
5. **Expected `flash_gate.py` result (`CONFIRMED` in-memory, Check `FG-01`):** Exit **`3` `INCONCLUSIVE`** — `boot-check code` (`MODEL_BASIS` `(0xEFE4, 0xF384)` overlap in 6 byte-runs inside `[0x4000F270, 0x4000F294)` and `[0x4000F35C, 0x4000F360)`). All 6 stage sums `PASS`, `overwritten = 0`, `blank space = 0`. Closing `INCONCLUSIVE` would require fresh-code proof of Context 2 teardown (which T-512 proved fails).
6. **How to test on stock & failure mode:** Intentionally corrupt 1 byte in Stage 29 (e.g., an unused string) without updating `[0x40000BA4]`. **If test fails:** A1 hits `PABT` → `DEAD>` or lockup (no `SPBoot>`); A2 wedges or fails `j 0x40000200` — leaving a broken NAND APP with **no built-in way back into Context 1 `SPBoot>`** (camera bricked unless another recovery path exists). **Do not pursue Design A.**

---

## 5. Design B — One-Shot RTC Flag + Warm Reset → Entry Verifier `SPBoot>`

### 5.1 Reset Mechanism Audit (`CONFIRMED` static / `PROVISIONAL` live)
Every reset/reboot routine across PA-0, UPD, and APP was audited directly from primary bytes (Checks `B-01..B-04`):
1. **`[0x1000003C] = 1` (`PROVISIONAL` — best software warm-reset candidate):**
   - Base-tracked scan finds **exactly 4 stores** across all three slices — APP `0x400005C8` (verifier fail), APP `0x4000F28C` (`thrMboot` stage sentinel), APP `0x4000F358` (`thrMboot` final sentinel), UPD `0x4000106C` (cardISP success) — and **0 loads** (Check `B-01`; base mutant `0x10000004` returns 0, Check `B-02`). Every store immediately follows `printf("reboot\n")`.
   - **Gap:** Live silicon behavior is **unproven** (`PROVISIONAL`).
2. **HW timer ch3 watchdog reset (`PA-0 0x2CEC(3, period)`: `[0x10000A32]=0x6977`, `[0x10000A30]=5`) — CRITICAL PA-0 TRAP (`CONFIRMED`, Check `B-03`):**
   - PA-0 `0xAF5C` arms ch3 in hardware reset mode (`ctrl=5`, magic `0x6977`), and PA-0 `0x3188` prints `"[SHOULD NOT BE THIS CASE!!!] watchdog reset, maskrom back to normal flow"`.
   - **Trap:** On watchdog reset, PA-0 `0x2C4` checks `[0x10000838] != 0` and branches to `0x2FFC → 0xAF00`, which reads **`RTC[0x53] & 0xF`**. If `RTC[0x53] & 0xF == 0` (the normal value), **PA-0 skips `0xD9C` (never loads UPD/APP!) and falls into `0x3044 → 0x3194 (DEAD>)` or `0x2FAC` (power-off)!** Using ch3 reset would require also setting `RTC[0x53]` non-zero — needlessly fragile compared to `[0x1000003C]=1`.
3. **Stock firmware-update completion (`B5` in T-500) & APP `"Reboot to ..."` (`CONFIRMED`, Check `B-04`):**
   - `SetupMenuVersionUp` (`0x40499130..0x404991BC`) waits on `[0x100003A3]&1` (power switch) and `[0x1000903C]&0x20` (`PLAYBACK`), saves flags via `0x40125138`, and calls **`0x401251B4` (`[SP5K_POWER_OFF]` → `0x4004186C(0,0)` → `0x400470CC(0)`, cutting power via `[0x100003A0]`)**.
   - APP's `"Reboot to View/Playback/1st power on"` (`0x40523DD0` + `0x40523E94`) arms an **RTC wakeup alarm** (`0x40041D14`, `"Force wake up process in %d sec.....\n"`) before calling power-off — requiring full RTOS/RTC drivers too heavy for a broken `thrMboot` failure state.
   - **Correction to T-512 shorthand:** `0x401EB2F8` (inside `0x401EB1EC..0x401EB3A8`) is `vndr/usb_vndr_0x76.c` ("Boot 1..4" USB-vendor RAM image loader via SRAM stub `0x401ED070`), **not** a general system reboot helper (Check `B-04`).

### 5.2 Warm-Reset Survival Storage Audit (`CONFIRMED` static / `PROVISIONAL` live)

| Storage Candidate | Touched by PA-0 / UPD before `0x40000338`? | Survives warm reset? | Cold-boot / loop safety | Verdict |
|---|---|---|---|---|
| **Internal SoC RTC scratch `RTC[0x48..0x49]`** (via `[0x10000980..0x1000098C]`, PA-0 `0xAB64`/`0xAC4C`, APP `0x40057484`) | **NO (`CONFIRMED`, Checks `B-05..B-07`):** APP `0x40028584`/`0x40028608` exposes 20 scratch regs `RTC[0x40..0x53]` (`r1+0x3A`), sole writer `0x40041C38` only writes offsets `0..5` (`RTC[0x10..0x15]`); PA-0/UPD/APP use `0x53` only; **0 fixed writers to `0x40..0x52`** | **YES (`PROVISIONAL` live):** battery-backed RTC domain — **bonus:** ALSO survives manual power-cycle if `[0x1000003C]=1` fails to reset! | **SAFE:** Verifier clears `RTC[0x48..0x49]=0` *before* entering `0x31D8` (one-shot); 2-byte magic `(0xA5, 0x5A)` has `2^-16` cold-collision odds (0 on cleared RTC) | **BEST FOR DESIGN B** |
| **SoC scratch `[0x10001300..0x100013FF]`** | `[0x10001300]` overwritten by UPD (`0x88888888`) & APP (`0x12345678`); `[0x10001304..06]` used by PA-0/UPD/APP; `0x10001307+` has **0 accesses** in PA-0/UPD/APP (`B-08`) | `UNKNOWN` (no proof silicon implements R/W flops at `0x10001308+`) | `UNKNOWN` | **REJECT** |
| **PA-0 SRAM `[0x3F000000, 0x3F010000)`** | `0x0000..0x4000` header; `0x4000..0x8000` L1/L2; `0xC000..0xC870` zeroed by PA-0 `0x6E4`; `0xD000..0xFFFF` params/stacks. Only `[0x3F008000, 0x3F00C000)` has 0 literal refs in PA-0/UPD | `UNKNOWN` (BootROM `>= 0x10000` unseen; SRAM retention across `[0x1000003C]=1` unproven) | Uninitialized cold SRAM risk (`2^-32` with 32-bit magic) | **REJECT** |
| **High DRAM** (e.g., `0x4F000000`) | PA-0 `0xD9C` re-runs `DRAMPAR3` (`0x1B68`) on `[0x10000838]==0`, re-initializing DDR3L controller without self-refresh | `UNKNOWN` (likely wiped/corrupted by DDR re-init) | Uninitialized cold DRAM risk | **REJECT** |

### 5.3 Exact Byte-Level Design B (and Extended B+) — Unicorn-Verified (`Checks B-10..B-16`)
- **Entry verifier hook (`0x40000340`, 4 B):** `0xEB0000E0` (`bl 0x400006C8`, replacing `bl 0x4000081C`).
- **Entry verifier cave `[0x400006C8, 0x4000071C)` (21 words = 84 B ≤ 92 B):**
  ```text
  0x400006C8: 0xE92D4010  push  {r4, lr}
  0x400006CC: 0xE30A4C4C  movw  r4, #0xAC4C        ; PA-0 RtcRegRead(reg)
  0x400006D0: 0xE3A00048  mov   r0, #0x48
  0x400006D4: 0xE12FFF34  blx   r4                 ; read RTC[0x48]
  0x400006D8: 0xE35000A5  cmp   r0, #0xA5
  0x400006DC: 0x1A00000C  bne   0x40000714         ; normal boot
  0x400006E0: 0xE3A00049  mov   r0, #0x49
  0x400006E4: 0xE12FFF34  blx   r4                 ; read RTC[0x49]
  0x400006E8: 0xE350005A  cmp   r0, #0x5A
  0x400006EC: 0x1A000008  bne   0x40000714         ; normal boot
  0x400006F0: 0xE30A4B64  movw  r4, #0xAB64        ; PA-0 RtcRegWrite(reg, val)
  0x400006F4: 0xE3A00048  mov   r0, #0x48
  0x400006F8: 0xE3A01000  mov   r1, #0
  0x400006FC: 0xE12FFF34  blx   r4                 ; ONE-SHOT CLEAR RTC[0x48]=0
  0x40000700: 0xE3A00049  mov   r0, #0x49
  0x40000704: 0xE3A01000  mov   r1, #0
  0x40000708: 0xE12FFF34  blx   r4                 ; ONE-SHOT CLEAR RTC[0x49]=0
  0x4000070C: 0xE8BD4010  pop   {r4, lr}
  0x40000710: 0xEA00001C  b     0x40000788         ; enter SPBoot> (ldr r3,=0x31D8; blx r3)
  0x40000714: 0xE8BD4010  pop   {r4, lr}
  0x40000718: 0xEA00003F  b     0x4000081C         ; tail-call stock 0x4000081C -> returns to 0x40000344
  ```
- **`thrMboot` failure trigger `[0x4000F270, 0x4000F28C)` (7 words = 28 B) + `[0x4000F33C, 0x4000F340)` (1 word = 4 B):**
  ```text
  0x4000F270: 0xE3A00048  mov   r0, #0x48
  0x4000F274: 0xE3A010A5  mov   r1, #0xA5
  0x4000F278: 0xEB012081  bl    0x40057484         ; APP lock-free RtcRegWrite(0x48, 0xA5)
  0x4000F27C: 0xE3A00049  mov   r0, #0x49
  0x4000F280: 0xE3A0105A  mov   r1, #0x5A
  0x4000F284: 0xEB01207E  bl    0x40057484         ; APP lock-free RtcRegWrite(0x49, 0x5A)
  0x4000F288: 0xEA000030  b     0x4000F350         ; stock [0x1000003C]=1; b 0x4000F35C (never falls through!)
  0x4000F33C: 0xEAFFFFCB  b     0x4000F270         ; final-sum fail -> same RTC-set + reset
  ```
- **Optional Design B+ extension (crash-before-UI):** Replace 1 word at `0x4000214C` (the `b .` dead loop inside APP fault handler `0x40001E40` reached whenever an exception fires *before* `CmdThreadEntry` registers `DEAD>`) with `b 0x4000F270` (`0xEA003447`). Safe because `0x40057484` uses zero OS locks; still cannot cover hangs or post-`DEAD>` crashes.
- **Unicorn 2.1.4 proofs (`CONFIRMED`, Checks `B-11..B-16`):** Both `0x4000F270` and `0x4000F33C` write `RTC[0x48]=0xA5, RTC[0x49]=0x5A`, write `[0x1000003C]=1`, and halt at `0x4000F35C`; entry verifier sees `(0xA5, 0x5A)`, clears both to `0` *before* reaching `0x31D8`, and an immediate re-run (`j 0x40000200`) falls through cleanly to `0x4000081C` with zero RTC writes and exact register/stack preservation; partial magic `(0xA5, 0x00)` and address mutant `0x48→0x4A` both fail to trigger.

### 5.4 Required 6-Item Matrix — Design B
1. **Failures covered:** Failed stage sums (stages 11/23/28/29/32) and failed final sum (`+0x44`), landing cleanly in Context 1. With optional B+ (`0x4000214C`), also early pre-`DEAD>` crashes (UNDEF/DABT/PABT).
2. **What it CANNOT cover:** Hang before UI (infinite loop/deadlock — never executes trigger), post-`DEAD>` crashes (in base B/B+), interrupted flash corrupting UPD/verifier, or a bug in the entry verifier itself.
3. **Exact bytes changed and where:** 4 spans (120 B span, 113 diff B, all `< 0x20000`): `[0x40000340, 0x40000344)`, `[0x400006C8, 0x4000071C)`, `[0x4000F270, 0x4000F28C)`, `[0x4000F33C, 0x4000F340)` (+ optional `[0x4000214C, 0x40002150)` for B+). **0 stage sums changed**, `+0x44` unchanged (`0x3FA3`), `+0x42` changes (`0x3828 → 0x383F` for B; `0x35BE` for B+), container `0x1FC` changes. Uses 84 of 92 B in stock non-zero dead cave `[0x400006C8, 0x40000724)`.
4. **Normal-boot delta & brick risk:** Executes ~45 instructions on every normal boot (calls PA-0 `0xAC4C(0x48)` which polls `[0x10000980]` with bounded timeout `0x44AA2` returning `-1`). **Brick risk:** A bug inside `[0x40000340]` or `[0x400006C8, 0x4000071C)` executes *before* Stage-9 check and *before* `SPBoot>` — a bad branch target, stack imbalance, or clobbered `r6` (`0x40000AD0`) would brick the camera before `SPBoot>` could run! (Note: PA-0 `0xAC4C` timeout is bounded, so an unresponsive RTC bridge degrades safely to `-1 != 0xA5` → normal boot.)
5. **Expected `flash_gate.py` result (`CONFIRMED` in-memory, Checks `FG-02`, `FG-03`):** Exit **`3` `INCONCLUSIVE`** — `boot-check code` only (`MODEL_BASIS` overlaps in `(0x0, 0x954)` and `(0xEFE4, 0xF384)`). All 6 stage sums `PASS`, `overwritten = 0`, `blank space = 0`. Closed by fresh-code cave census (`[0x40000B00]==6`), fresh-code Unicorn emulation of trigger/clear/fallthrough paths, and live verification of `RTC[0x48..0x49]` + `[0x1000003C]=1`.
6. **How to test on stock & failure mode:** Two-stage test on an otherwise stock image: (a) flash Design B with all 6 stage sums valid → verify normal UI boot; (b) test trigger *without* bricking by setting `RTC[0x48]=0xA5, RTC[0x49]=0x5A` via `rtcreg` or a volatile PTP RAM write, then power-cycling (or testing `[0x1000003C]=1`), and verifying `SPBoot>` opens cleanly and clears `RTC[0x48..0x49]` so `j 0x40000200` boots stock UI. **If test fails:** A bug in `0x40000340`/`0x400006C8` bricks before `SPBoot>` (unrecoverable without H13/chip-off); a failure in `[0x1000003C]=1` alone leaves the camera hung at `0x4000F35C`, **but** because `RTC[0x48..0x49]` was already written, manually power-cycling STILL enters `SPBoot>`!

---

## 6. Design C — Held 2-Button Chord at Power-On → Entry Verifier `SPBoot>` (Preliminary Pick)

### 6.1 Complete X half Physical Button & GPIO Audit (`CONFIRMED` static / `PROVISIONAL` live pad-state)
Directly decoded from APP's raw button reader `0x40122EF4` (Check `C-01`), corroborated by `PreBoot ulPwrOnButton` `0x400DF3F4..0x400DF428` and FWUP completion `0x40499130..0x4049914C` (Check `C-02`), and cross-mapped to UPD's GPIO HAL table `0x4008E510` (Check `C-03`):

| Physical Control | APP Key / `ulPwrOnButton` | Exact MMIO Register & Bit | Active Polarity | GPIO Group / Pin | Interface | Usable at `0x40000338`? |
|---|---|---|---|---|---|---|
| **Playback (`PLAY`)** | `MSG_KEY_PLAYBACK` (`0x0F`/`0x2F`), `ulPwrOnButton` bit 1 | **`[0x1000903C]` bit 5 (`0x20`)** | **Active-LOW (`0` = held)** | Group 0, Pin 5 (`DISP`/`GEN`) | **Raw digital GPIO** | **YES** (chord button #1) |
| **Shutter S2 (full)** | `MSG_KEY_SNAP2` (`0x01`/`0x21`), `ulPwrOnButton` bit 6 | **`[0x1000A10E]` bit 1 (`0x02`)** | **Active-LOW (`0` = held)** | Group 5, Pin 17 (`TG`/`Sensor`) | **Raw digital GPIO** | **YES** (chord button #2) |
| **Shutter S1 (half)** | `MSG_KEY_SNAP1` (`0x02`/`0x22`) | **`[0x1000A10E]` bit 0 (`0x01`)** | **Active-LOW (`0` = held)** | Group 5, Pin 16 (`TG`/`Sensor`) | **Raw digital GPIO** | Yes (redundant with S2) |
| **Flash switch** | `MSG_KEY_SWITCH_FLASH` (`0x14`/`0x34`) | `[0x1000A10D]` bit 5 (`0x20`) | Active-HIGH (`1` = ON) | Group 5, Pin 13 | Raw digital GPIO | **Avoid** (latching switch) |
| **Power switch** | Power ON/OFF (`0x40499130`) | `[0x100003A3]` bit 0 (`0x01`) | `1` = ON, `0` = OFF | Group 7 (PMU) | Raw digital PMU | No (must be ON to boot) |
| **Group 4 Pin 14** | Key `0x32` (`0x40122F38 → 0x40043454(4, 0xE)`) | `[0x100009D0]` bit 14 (`0x4000`) | Active-LOW (`0` = active) | Group 4, Pin 14 (`SYS`) | Raw digital GPIO | Unmapped physical control (`PROVISIONAL`) |
| **LCD touch / dial / sub-LCD** | `TupKey`, etc. | I2C / SAR ADC | — | — | I2C / SAR ADC | **NO** (needs APP drivers) |

### 6.2 Pre-APP Readiness & Accidental-Trigger Analysis (`CONFIRMED` static / `PROVISIONAL` live)
- **Why `[0x1000903C]` & `[0x1000A10E]` require ZERO APP drivers (`CONFIRMED`, Checks `C-03`, `C-04`):**
  1. UPD's own pre-APP button-scan loop (`0x40000BA8 → 0x4006573C`) reads Group 0 (`0x40074350 → [0x1000903C]`) and Group 5 (`0x40073150 → [0x1000A10C]`) **directly without calling any pinmux, direction, pull-up, or clock-gate init first** (even though `[0x100040B4]==0` skips that loop on this unit, the code proves iCatch designed those registers to be readable pre-APP).
  2. Exhaustive APP GPIO HAL census (`0x4000F938` `func_sel` & `0x4000F8B0` `dir`): APP has **0 calls** configuring Group 0 pin 5 (`mask 0x20`, `PLAYBACK`) and **0 calls** configuring Group 5 pin 16 (`SNAP1`); the sole Group 5 call (`0x40122E7C`, pin 17 `SNAP2`) executes *after* `PreBoot` (`0x400DF3F4 → 0x40122EF4`) has already read `[0x1000A10E]`!
  3. PA-0 (`0x48C..0x4AC`) and UPD (`0x40069D8C`, `0x40012420`) have already run early clock setup before `0x40000200`.
- **Accidental-trigger & stuck-button immunity:** Requiring **BOTH** `PLAYBACK` (`[0x1000903C].b5 == 0`) **AND** `SHUTTER S2` (`[0x1000A10E].b1 == 0`) held continuously for **~199 ms** (`0x520000` ticks of the 27 MHz ARM Generic Timer `CNTPCT`, initialized by PA-0 `0x454`) eliminates pocket/bag triggers, single-button power-on (e.g., Fujifilm Playback-button boot), and single stuck-button faults. If ever triggered by accident, simply power-cycling without holding both buttons boots normally!
- **Residual live risk (`PROVISIONAL`):** If either `0x10009000` or `0x1000A000` were clock-gated and returned `0x00` at `0x40000338`, active-LOW checks would evaluate true on every boot — **mandatory live pre-check:** read `[0x1000903C]` and `[0x1000A10E]` (released vs held) before flashing Design C.

### 6.3 Exact Byte-Level Design C — Unicorn-Verified (`Checks C-05..C-11`)
- **Entry verifier hook (`0x40000340`, 4 B):** `0xEB0000E0` (`bl 0x400006C8`, replacing `bl 0x4000081C`).
- **Entry verifier cave `[0x400006C8, 0x40000718)` (20 words = 80 B ≤ 92 B, ZERO literal pool, ZERO stack writes, ZERO PA-0 calls):**
  ```text
  0x400006C8: 0xE3A00201  mov   r0, #0x10000000
  0x400006CC: 0xE2801A09  add   r1, r0, #0x9000    ; r1 = 0x10009000 (GPIO Group 0)
  0x400006D0: 0xE5D1203C  ldrb  r2, [r1, #0x3C]    ; PLAYBACK (bit 5, active-LOW)
  0x400006D4: 0xE3120020  tst   r2, #0x20
  0x400006D8: 0x1A00004F  bne   0x4000081C         ; NOT held -> normal boot! (6 insns total!)
  0x400006DC: 0xE2800A0A  add   r0, r0, #0xA000    ; r0 = 0x1000A000 (GPIO Group 5)
  0x400006E0: 0xE5D0210E  ldrb  r2, [r0, #0x10E]   ; SHUTTER S2 (bit 1, active-LOW)
  0x400006E4: 0xE3120002  tst   r2, #0x02
  0x400006E8: 0x1A00004B  bne   0x4000081C         ; NOT held -> normal boot!
  0x400006EC: 0xEC53CF0E  mrrc  p15, #0, ip, r3, c14 ; ip = start CNTPCT_lo (27 MHz)
  0x400006F0: 0xE5D1203C  ldrb  r2, [r1, #0x3C]    ; debounce loop: re-read PLAYBACK
  0x400006F4: 0xE5D0310E  ldrb  r3, [r0, #0x10E]   ;                re-read SHUTTER S2
  0x400006F8: 0xE3120020  tst   r2, #0x20
  0x400006FC: 0x03130002  tsteq r3, #0x02          ; Z=1 iff BOTH still held
  0x40000700: 0x1A000045  bne   0x4000081C         ; released early -> normal boot!
  0x40000704: 0xEC532F0E  mrrc  p15, #0, r2, r3, c14 ; r2 = now CNTPCT_lo
  0x40000708: 0xE042200C  sub   r2, r2, ip         ; wrap-safe elapsed ticks (mod 2^32)
  0x4000070C: 0xE3520852  cmp   r2, #0x520000      ; >= 5,373,952 ticks (~199.0 ms @ 27 MHz)?
  0x40000710: 0x3AFFFFF6  blo   0x400006F0         ; keep polling
  0x40000714: 0xEA00001B  b     0x40000788         ; held 199 ms -> stock SPBoot> (0x31D8)!
  ```
- **Unicorn 2.1.4 proofs (`CONFIRMED`, Checks `C-06..C-11`):**
  - Normal boot (`0xFF, 0xFF`): reaches `0x4000081C` in **exact 6 extra instructions**, 0 stack writes, all registers (`r4..r11`, `sp`, `lr`) intact (`C-06`).
  - PLAYBACK-only (`0xDF, 0xFF`), SHUTTER-S2-only (`0xFF, 0xFD`), and early-release at ~111 ms (`< 199 ms`): all reject cleanly to `0x4000081C` (`C-07..C-09`).
  - Both held ≥ 199 ms across 32-bit `CNTPCT` wrap (`0xFFFFF000 → 0x005FF000`): lands cleanly at `0x31D8` (`C-10`).
  - Base mutant (`0x10009000 → 0x10008000`): fails to trigger `0x31D8` (`C-11`).

### 6.4 Required 6-Item Matrix — Design C
1. **Failures covered:** **ALL FOUR software brick classes** — failed stage sums (stages 11/23/28/29/32), failed final sum (`+0x44`), crash before UI (UNDEF/DABT/PABT like Dec-30 Boot 1), AND hang/deadlock before UI — because holding `PLAYBACK + SHUTTER S2` at power-on diverts directly to Context 1 `SPBoot>` *before* Stage-9 verification, accept tail, `.bss` zeroing, or any modded code `>= 0x20000` executes!
2. **What it CANNOT cover:** Interrupted flash that corrupts UPD (`0x200..0xA2C00`) or the APP entry verifier `[0x40000200, 0x40000790)` itself, or a broken Design C stub itself. (An interrupted flash corrupting APP `>= 0x20000` is already caught by stock Stage-9 mismatch → `SPBoot>`, AND also covered by Design C's button hold!)
3. **Exact bytes changed and where:** 2 spans (84 B span, 76 diff B, all `< 0x20000`): `[0x40000340, 0x40000344)` (4 B) + `[0x400006C8, 0x40000718)` (80 B). **0 stage sums changed**, `+0x44` unchanged (`0x3FA3`), `+0x42` changes (`0x3828 → 0x3137`), container `0x1FC` changes. Uses 80 of 92 B in stock non-zero dead cave `[0x400006C8, 0x40000724)`. **Zero changes to `thrMboot`.**
4. **Normal-boot delta & brick risk:** Executes **exact 6 instructions** (`bl 0x6C8; mov; add; ldrb [0x1000903C]; tst #0x20; bne 0x4000081C`), 1 MMIO byte load, 0 stack writes, 0 PA-0 calls. **Brick risk:** Because `0x40000340` runs *before* Stage-9 check and *before* `SPBoot>`, a bug in those 6 instructions (e.g., wrong branch offset, faulting MMIO address, or clobbered `r6`/`lr`) would brick the camera before `SPBoot>` can run — which is why Unicorn verification + a single live readback of `[0x1000903C]`/`[0x1000A10E]` are mandatory before flashing.
5. **Expected `flash_gate.py` result (`CONFIRMED` in-memory, Check `FG-04`):** Exit **`3` `INCONCLUSIVE`** — `boot-check code` only (`MODEL_BASIS` `(0x0, 0x954)` overlap in 8 byte-runs strictly inside `[0x40000340, 0x40000344)` and `[0x400006C8, 0x40000718)`). All 6 stage sums `PASS`, `overwritten = 0`, `blank space = 0`. Closed by fresh-code cave census (`[0x40000B00]==6`), fresh-code Unicorn emulation of normal/partial/early-release/wrap-trigger paths + base mutant, and live GPIO readback.
6. **How to test on stock & failure mode:**
   - **Step 0 (non-invasive live pre-check, zero flash):** Read `[0x1000903C]` and `[0x1000A10E]` released vs holding `PLAYBACK` vs holding `SHUTTER S2` (via existing read-only PTP/UART session) to confirm bit 5 & bit 1 toggle `1 → 0` and neither bus reads `0x00`.
   - **Step 1 (on otherwise stock image):** Flash Design C (with zero other mods, stock `2.00` UI intact).
     - Power on normally (no buttons held) → confirm stock UI boots identically.
     - Power off; power on holding `PLAYBACK` only, then `SHUTTER S2` only → confirm stock UI boots normally (no false trigger).
     - Power off; attach UART (115200 8N1); power on holding **BOTH `PLAYBACK + SHUTTER S2`** for ~0.5 s → confirm `Entering SP-Boot` / `SPBoot>` appears; type `j 0x40000200` (buttons released!) → confirm stock UI boots cleanly!
   - **What happens if that test fails:**
     - *False-positive trigger (e.g., bus read `0x00`):* **NOT a brick!** Camera lands cleanly in Context 1 `SPBoot>`; operator runs `w l 0x40000340 0xeb000135` + `cachef` + `j 0x40000200` → stock UI → reinstall genuine stock `FPUPDATE.DAT` (using `V3` RAM patch from T-512).
     - *False-negative (chord does not trigger `SPBoot>`):* **NOT a brick!** Camera boots stock UI normally; inspect live `[0x1000903C]`/`[0x1000A10E]` or reinstall genuine stock `FPUPDATE.DAT` via normal menu.
     - *Crash inside the 6-instruction normal-boot path (e.g., bad encoding or bus abort on `[0x1000903C]`):* **WOULD BRICK** before `SPBoot>` — mitigated to near-zero by Unicorn-verified exact machine words (`C-06..C-11`) plus Step 0 live readback proving `[0x1000903C]` & `[0x1000A10E]` are readable without bus fault.
