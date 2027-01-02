# T-515 — Independent Fresh-Code Validation of T-512 & T-513 (Built-in Rescue Entry Study, Parts 1 & 2)

**Task:** T-515 (Linear `XHF-773`, Tier 0 offline read-only fresh-code independent validation).  
**Date:** 2027-01-02.  
**Targets Under Test:**
- `research/recovery/T-512-spboot-recovery-feasibility.md` (Part 1)
- `research/recovery/T-513-rescue-entry-designs.md` (Part 2)
- Cross-task consistency with `research/recovery/T-514-forced-load-and-interrupted-flash.md` (Part 3) and `scripts/images/flash_gate.py` (reference model only).

**Fresh Verification Oracle:** `tests/t515-rescue-entry-validation.py` — 100% clean-room Python + Capstone 5.0.7 + Unicorn 2.1.4 directly against the four hash-gated primary binaries, with **zero imports** from `scripts/disassembly/t512_*`, `t513_*`, `t514_*`, or `scripts/images/flash_gate.py`.

---

## 0. Verdict: **PASS WITH CORRECTIONS**

- **Result:** **`33 PASS, 0 FAIL`** (21 primary fresh-code verification checks + 12 address/base/bit/byte mutant controls), exit `0`, two consecutive runs byte-identical (`diff -q` clean).
- **Load-bearing technical verdicts confirmed:**
  - **T-512 (Part 1):** Context 1 (`CONDITIONAL YES`) and Context 2 (`NO`) stand as written. Every PA-0 command-table entry (`0xD814`), `uartld`/`chksum`/`V3` behavior, Stage-9 & `thrMboot` NAND re-read proof, 3-field RAM-only override (`[0x3F00000C]=0x01000000`, `[0x3F00C530]=0x01000000`, `[0x3F000044]=0x0000`), CodeSentry 2-region T-364 correction (`0x4002AC00`), and Context 2 blockers (`L1[0]` unmap, UART0 RX ISR drain, accept-tail overwrite/zeroing) reproduced cleanly in fresh code and Unicorn 2.1.4.
  - **T-513 (Part 2):** Dropping Design A (`CONFIRMED`), Design B as viable secondary (`PROVISIONAL`), and Design C as preliminary pick (`PROVISIONAL` pending pre-APP GPIO verification) all hold after adversarial testing. Every proposed ARM32 word, branch offset, checksum delta (`+0x42`, `+0x44`, all 6 stage sums), and fresh `MODEL_BASIS`/blank-space evaluation matched to the bit. Adversarial checks on the `0x40000340` register ABI (`P2-01`), Design B's `0x40057484` stage placement (`P2-05` — Stage 9, not Stage 11), and Design C's MMU mapping (`P2-08`) all passed.
- **Five corrections / operational risks caught (must be fixed before any Step 0 / Step 1 live action):**
  1. **CRITICAL PRE-FLASH GATE CORRECTION (T-513 §6.4 Step 0 — Clock-Gating Gap, `P2-08`):** Reading `[0x1000903C]` and `[0x1000A10E]` from a **booted-APP PTP session** does **not** prove they are un-clock-gated or input-ready at pre-APP `0x40000340`. PA-0 (`0x48C..0x4AC`) + UPD (`0x40012420`) leave clock-enable registers `[0x10000060..0x6C]` at `(0x07, 0x088B0045, 0x00010000, 0x00000200)`, whereas APP startup (`0x400037E8..0x40003B30`) leaves `(0xFB, 0x8883E157, 0x018D4220, 0x000001F0)` — adding enabled clock bits `[0x64]+=0x8000E112`, `[0x68]+=0x018C4220`, `[0x6C]+=0x000001F0` (and `0x40122E7C` configures Group 5 pin 17 `SNAP2`). In addition, `standby_ex.c` (`0x403291C8..0x403292B0`) wraps `[0x10009030..0x10009B01]` reads in `[0x10000064]` bit 22 (`0x400000`), although `PreBoot` (`0x400DF3F4`) reads `[0x1000903C]` with bit 22 OFF. **Required fix:** Step 0 must read `[0x1000903C]` and `[0x1000A10E]` in a **Context-1 / pre-APP `SPBoot>`** state (or prove via pre-APP read that neither register reads `0x00` or bus-hangs), NOT only from booted APP over PTP.
  2. **T-513 §6.4 Step 1 Contradiction with T-512 §3.3 — Stock-Test Image Needs `V1`+`V3` (`P1-04`, `P2-11`):** T-513 §6.4 Step 1 instructs flashing Design C *"with zero other mods"* and reverting via *"normal menu"* on false-negative. Stock `SetupMenuVersionUpCheck` (`0x40486228: cmp r3, #6; bls reject`) **rejects** `2.00.06 -> 2.00.06` (`OlderVer` error `8/5`). Installing Step 1 via stock menu requires a version bump (`V1`) or RAM-patched `V3`, and menu-reverting to genuine stock `2.00.06` `FPUPDATE.DAT` on a false-negative **requires `V3` (`0x40486228 -> 0xE3530000` + Stage-29 sum `0x9677 -> 0x9671`)** in the Step 1 image.
  3. **T-513 §5.1 Stale Watchdog Terminology vs T-514 (`P2-11`):** T-513 §5.1 calls `0x6977` written by PA-0 `0x2CEC` to `[0x10000A32]` `"magic 0x6977"`. Re-verified against PA-0 `0x2CF4` (`movw ip, #0x6977`): as T-514 Discovery 1 showed, `0x6977 = 26,999 = (27,000,000 / 1,000) - 1` is the **1 kHz (1 ms) timer prescaler**, not an unlock magic.
  4. **T-512 §3.1 / §7.1 Off-by-4-Byte Unreachable Cave Range (`P1-10`, `P2-02`):** T-512 calls `[0x400006C4, 0x40000720)` *"the 92-byte unreachable cave."* In stock APP, `0x400006C4` is the **live** instruction `b 0x40000724` (`0xEA000016`) executed on every boot after `.bss` zeroing; the actual 92-byte unreachable cave is **`[0x400006C8, 0x40000724)`** (as T-513 §3 states correctly).
  5. **T-512 §0 `0x401EB2F8` Label (Already Flagged by T-513 §5.1, Re-Confirmed in `P2-11`):** `0x401EB2F8` is `vndr/usb_vndr_0x76.c` (USB-vendor RAM image loader referencing `pispBuf`/`pimemBuf` at `0x40B18174`), not a general APP reboot helper.

---

## 1. What was NOT emulated or tested

- **No live camera, UART, SD, USB, NAND, GPIO, RTC, watchdog, or flash execution was performed.** Every check in `tests/t515-rescue-entry-validation.py` is offline static disassembly + Unicorn 2.1.4 CPU-only emulation against the four hash-pinned binaries.
- **Pre-APP silicon clock-gating and pad state of `[0x1000903C]` and `[0x1000A10E]` at `0x40000340` (`PROVISIONAL`):** While MMU mapping (`L1[0x100] = 0x10010417`) is `CONFIRMED` for both PA-0 and UPD, whether any of the clock-gate bits enabled only by APP (`[0x10000064] & 0x8000E112`, `[0x10000068] & 0x018C4220`, `[0x1000006C] & 0x000001F0`) gate Group 0 (`0x1000903C`) or Group 5 (`0x1000A10E`) on physical silicon—and whether reading a clock-gated register returns `0x00` or **bus-hangs**—was **not** tested on hardware.
- **Live `[0x1000003C] = 1` warm-reset semantics and `RTC[0x48..0x49]` retention (`PROVISIONAL`):** Unicorn verified register writes to `[0x1000003C]` and the mocked `[0x10000980..0x1000098C]` RTC bridge, but actual silicon reset routing (PA-0 `[0x10000838]` state), CodeSentry reset behavior, and battery-backed `RTC[0x48..0x49]` retention across warm reset / cold power-cycle were **not** tested on silicon.
- **Live 14.9 MB chunked `uartld` throughput/FIFO overrun margin at 115200 baud (~21.6 min) and full-OS boot under the 3-field RAM-only override (`PROVISIONAL`):** Unicorn proved Entry Verifier `0x40000338`, `0x40000878`, Hook 2 `0x40029E04`, and Hook 3 `0x4002A174` over all 6 stages, but full ThreadX/LCD/SD/updater execution after `thrMboot` and live UART0 FIFO depth were **not** modeled.
- **CodeSentry live silicon AXI fault/disarm behavior (`PROVISIONAL` / `UNKNOWN`):** Unicorn proved every register write of `0x4002AC00(2)` and `0x4002AC00(0)`, but live AXI poison/stall semantics and undocumented write-lock bits were **not** tested on silicon.
- **Hardware MMU/caches/CP15/GIC/timers/DMA/ThreadX:** Inside Unicorn, `mrrc p15, #0, ..., c14` (`CNTPCT`), RTC bridge `[0x10000980..0x1000098C]`, UART0 FIFO `[0x10000911/91C]`, OS locks (`0x4000C30C`), `irqIsrReg` (`0x40003D7C`), `printf` (`0x2700`/`0x40004064`), and PA-0 cache/NAND wrappers (`0xB34`/`0x400008E8`) were modeled via Python hooks.
- **Blind spots of static scans:** Indirect `blx reg` calls, computed non-literal address arithmetic, and BootROM code at `PA >= 0x10000` (outside the composed 64 KiB PA-0 page) are not visible to direct-branch or literal-pool scans.

---

## 2. Provenance & Reproducibility

### Hash-Gated Primary Inputs (fail-closed exit `2` on any mismatch)

| Input | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| APP (`2.00`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD (`2.00`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| PA-0 page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 (`0x10000`) | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

- **Command:** `.venv/bin/python3 -B tests/t515-rescue-entry-validation.py` (Python 3.12, Capstone 5.0.7, Unicorn 2.1.4).
- **Result:** `SUMMARY: 33 PASS, 0 FAIL`, exit `0`; two consecutive runs confirmed byte-identical via `diff -q`.
- **Address spaces:** APP & UPD link at `VA = 0x40000000 + offset`; PA-0 uses `VA = PA = offset`. All byte/sector ranges are end-exclusive `[start, end)`.

---

## 3. Verification Matrix — Parts 1 (T-512), 2 (T-513), and Cross-Task Consistency

| Check ID | Scope / Claim Under Test | Status | Fresh-Code Evidence & Corrections |
|---|---|---|---|
| `P1-01` | PA-0 command table `[0xD814, 0xDA14)` (32 entries, 0 flash-writing commands) | **VERIFIED** | All 32 entries match exact names & handler PAs; `0xB0D4 cmp r4, #0x20` confirms fixed 32-entry table; 0 flash-write commands. |
| `P1-02` | PA-0 `uartld` (`0xBCD4`), `getc` (`0x2DB4`), `timer_us` (`0x2D18`) | **VERIFIED** | `0x2DB4` checks only `[0x10000911] & 2` (0 RX error/overrun checks); `0x2D18` magic `0x2F684BDB` matches exact `ticks // 27`; Unicorn proves infinite wait on 0 bytes (`pc=0xbd0c`) and exact exit boundary `0x1E8480` (stay) vs `0x1E8481` (exit, prints `0xF4A8`, `r1=16`). |
| `P1-03` | PA-0 `chksum` (`0xB2F4`) 32-bit LE word-sum formula | **VERIFIED** | Unicorn matches reference formula across 4 aligned & unaligned `(start, size)` test cases (`(0,0x100)`, `(1,0x103)`, `(3,0x15)`, `(2,7)`). |
| `P1-04` | `V3` (`0x40486228`) `SetupMenuVersionUpCheck` (`0x404861F8`) + Stage-29 & `checksum2` deltas | **VERIFIED** | Stock `0xE3530006` rejects SD `2.00.06` (`ret=1`); `V3` `0xE3530000` accepts (`ret=0`); Stage-29 sum `0x9677 -> 0x9671` (`-6`), `checksum2` `0x3FA3 -> 0x3F9D` (`-6`); all other 5 stage sums & `+0x42` (`0x3828`) unchanged. |
| `P1-05` | UPD `:DEF_FW2` full-image load & 0 writes to `[0x3F00C500, 0x3F00C580)` | **VERIFIED** | UPD `0x4000F6C0 bge 0x4000F6F4` skips single-block clamp for `:DEF_FW2`; 0 UPD literal refs in `[0x3F00C500, 0x3F00C580)`. |
| `P1-06` | Entry Verifier `0x40000338` (full Stage 9) stock vs `[0x3F00000C]=0x01000000` | **VERIFIED** | Unicorn: stock `0x40000` invokes 6 NAND reads (all sectors `>= 0x200`, `AD+C=0x39310`); override `0x01000000` passes Stage 9 (`0x8E05`) with **0 NAND reads** and `AD+C=0x0`. |
| `P1-07` | `thrMboot` Hook 2 (`0x40029E04`) + Hook 3 (`0x4002A174`) across all 5 stages + final check | **VERIFIED** | Unicorn: stock `0x40000` hits NAND-read leg `0x40029E68`; 3-field override (`0x01000000`, `0x01000000`, `0x0000`) + `V3` + Stage-29 `0x9671` yields **0 NAND-leg hits**, all 5 stages `ret=0`, and final `0x4002A174(-1)` `ret=0` (`0x0000 == 0x0000`). |
| `P1-08` | Subtle hole check: APP pool refs to `[0x40000C80, 0x40000EC0)` | **VERIFIED** | Exact whole-APP scan finds 3 refs to `0x40000C80` (`0x400008C0`, `0x4002A164`, `0x4002A1F0`) and 9 refs to `0x40000E80` (all in `0x40028A00..0x4002A200`), 0 other offsets. `[0x3F00000C]=0x01000000` (`mul` overflow in `0x4000081C` `[0x40000AD0]`) is never read when `r5=0x8000 > 0x71C2`. |
| `P1-09` | CodeSentry (`0x10015000`) 2-region T-364 correction + UPD disarm | **VERIFIED** | Unicorn `0x4002AC00(2)` registers IRQ `0xC1 -> 0x40001B10`, sets `[0x10015800/08]=0x1B`, `[0x10015886]=1`, `[0x10015871]=0xF`, R0 `[0x1820..0xD5D7B0]` (`w=0xFFFF, r=0`), R1 `[0..0x950]` (`w=0xFFFF, r=0`), `[0x10015873]=3`. `0x4002AC00(0)` zeroes all W/R masks. UPD `0x4000F1C8` calls `0x400874E8(0)`. |
| `P1-10` | Context 2 blockers (`L1[0]` unmap, UART0 RX ISR drain, accept-tail copy/`.bss` zero) | **VERIFIED WITH CORRECTION** | `0x40003B34 -> 0x40001840` zeroes `[0x3F004000]`; Unicorn proves `0x4002A468(35)` drains `[0x41,0x42,0x43]` from `[0x1000091C]`; accept-tail copies `[0x40E37C00..+0x674) -> [0x3F000000,0x3F000674)` and zeroes `[0x40E37C00,0x40E68880)`. **Correction:** T-512 §3.1/§7.1 wrote `[0x400006C4,0x40000720)`; `0x400006C4` is LIVE `b 0x40000724`; unreachable cave is `[0x400006C8,0x40000724)`. |
| `P2-01` | **CRITICAL ABI CHECK** at hook site `0x40000340 -> 0x4000081C -> 0x40000344` | **VERIFIED** | Disassembly of `0x40000338..0x40000390`, `0x4000081C..0x40000874`, `0x400007F4..0x40000800` + full Unicorn run: poisoning `r0..r3`, `ip`, and `CPSR.NZCV` at `0x40000340` still passes real `0x4000081C`, returns to `0x40000344`, and completes Stage 9 (`ACCEPT`). Only `r6=0x40000AD0` (preserved by B & C) is live (`M-06`). |
| `P2-02` | Stock cave `[0x400006C8, 0x40000724)` non-zero & caller census | **VERIFIED** | All 23 words non-zero; whole-APP B/BL refs are strictly `0x40000370 -> 0x400006C8` and internal `0x400006CC -> 0x40000710`; 0 literal refs in `[0x400006C0,0x40000728)`; `[0x40000B00] == 6 != 0`. |
| `P2-03` | Design A1 `PABT` + Design A2 words/deltas + `thrMboot` `0x700` stack | **VERIFIED** | Unicorn A1 hits `UC_ERR_FETCH_UNMAPPED` (`PABT`, errno `8`) at `0x31D8`; A2 branch targets (`0x4000186C`, `0x4002AC00`, `0x4000F270`) exact; `+0x42`: `0x3828 -> 0x38BE`, `+0x44`: `0x3FA3`; `0x4000F3EC = 0xE3A03C07` (`mov r3, #0x700`). |
| `P2-04` | Design B `[0x1000003C]` census, PA-0 ch3 `0x2FFC -> 0xAF00` trap, `RTC[0x40..0x53]` writers | **VERIFIED** | Base-tracked scan finds exactly 4 stores (`UPD 0x4000106C`, `APP 0x400005C8/F28C/F358`) and 0 loads (note: `0x4032A258` is `[0x1000403C]`, not `0x1000003C`); PA-0 `0x302C..0x3040` trap confirmed; `0x40028584/608` maps offsets `6..25 -> RTC[0x40..0x53]` with sole caller `0x40041C38` writing `0..5`; 0 fixed writers to `RTC[0x40..0x52]` in PA-0/UPD/APP. |
| `P2-05` | **CRITICAL CHECK:** Design B `0x40057484` stage placement & lock-free/AAPCS check | **VERIFIED** | `0x40057484` (offset `0x57484`, sector `0x2BA`) sits strictly in **Stage 9** `[0x20000, 0xB9800)` (NOT Stage 11), so it is already verified before `thrMboot` runs; 0 OS locks, 0 `.bss` literals, sole external call is timeout `printf 0x40004064`; PA-0 `0xAC4C`/`0xAB64` preserve `r4..r11` (8 B stack). |
| `P2-06` | Design B (& B+) encodings, branch arithmetic & full Unicorn e2e trigger -> clear -> re-run | **VERIFIED** | All 10 branch words match arithmetically; `0x4000F270` & `0x4000F33C` both write `RTC[0x48..0x49]=(0xA5,0x5A)`, `[0x1000003C]=1`, halt at `0x4000F35C`; entry verifier clears `RTC[0x48..0x49]=(0,0)` before `0x31D8`; immediate re-run reaches `0x4000081C -> 0x40000344 -> ACCEPT`; `+0x42`: `0x383F` (B) / `0x35BE` (B+), `+0x44`: `0x3FA3`. |
| `P2-07` | Design C GPIO decode across APP `0x40122EF4`, `PreBoot` `0x400DF3F4`, FWUP `0x40499130`, UPD `0x4006573C`/`0x4008E510` | **VERIFIED** | `PLAYBACK = [0x1000903C]` bit 5 (`0x20`, active-LOW); `SHUTTER S2 = [0x1000A10E]` bit 1 (`0x02`, active-LOW); UPD table `0x4008E510+0xE0` maps Group 0 -> `0x40074350`, Group 5 -> `0x40073150`. |
| `P2-08` | **CRITICAL ADVERSARIAL CHECK:** Design C MMU & clock-gating audit at `0x40000340` | **VERIFIED WITH SAFETY CORRECTION** | Both PA-0 & UPD map `L1[0x100]=0x10010417` (`[0x10000000,0x10100000)` -> MMU-mapped). **Clock-gate risk caught:** PA-0+UPD leave `[0x10000060..0x6C] = (0x07, 0x088B0045, 0x00010000, 0x00000200)`, whereas APP post-`0x40003B30` leaves `(0xFB, 0x8883E157, 0x018D4220, 0x000001F0)` (extra enabled bits `[0x64]+=0x8000E112`, `[0x68]+=0x018C4220`, `[0x6C]+=0x000001F0`), and `standby_ex.c` (`0x403291C8`) brackets `[0x10009030..0x10009B01]` reads in bit 22 (`0x400000`). **Consequence:** T-513 §6.4 Step 0 PTP peek in booted APP is **not** sufficient proof of pre-APP clock readiness; Step 0 must check in pre-APP `SPBoot>`. |
| `P2-09` | Design C encodings, branch arithmetic & full Unicorn e2e (`0x40000338 -> 0x400006C8 -> 0x4000081C -> 0x40000344 -> Stage 9`) | **VERIFIED** | All 6 branch words exact; normal boot = **exact 6 extra insns, 0 stack writes**, `r6`/`lr`/`sp` preserved -> `ACCEPT`; PLAYBACK-only, SHUTTER-S2-only, and early-release (~111 ms) all -> `ACCEPT`; both held >= 199 ms across 32-bit `CNTPCT` wrap (`0xFFFFF000 -> 0x00520000`) -> `SPBOOT` (`0x31D8`); `+0x42 = 0x3137`, `+0x44 = 0x3FA3`. |
| `P2-10` | Fresh-code `flash_gate`-equivalent evaluation for A2, B, B+, C | **VERIFIED** | Stock container sum `[0, 0x09E1D16A) == 0`; all 4 designs pass all 6 stage sums, have 0 overwritten-region hits and 0 stock-zero blank-space hits, and overlap `MODEL_BASIS` -> expected exit `3` (`INCONCLUSIVE`). |
| `P2-11` | Cross-task consistency (T-512 vs T-513 vs T-514) | **CORRECTIONS FOUND** | (1) `0x6977` = `26,999` 1 ms prescaler (`PA-0 0x2CF4`), correcting T-513 §5.1 `"magic 0x6977"`; (2) `0x401EB2F8` = USB-vendor ISP loader (`pispBuf`), confirming T-513's correction of T-512; (3) T-514 `+2` `damage FW1 checksum1` guard is collision-free for A2/B/B+/C vs stock `0x3828`; (4) T-513 §6.4 Step 1 without `V1`/`V3` contradicts T-512 §3.3 (stock `0x40486228` blocks `2.00.06 -> 2.00.06` install and menu revert). |

---

## 4. Mutant Control Table (12/12 Caught)

Every address, base, bit-mask, and byte mutant was executed in fresh code (Unicorn 2.1.4 or static scanner) and confirmed to fail / flip the branch as required:

| Mutant ID | Target Claim | Mutation Applied | Observed Result | Status |
|---|---|---|---|---|
| `M-01` | `P1-03` (`chksum`) | Drop 1 byte at offset 17 of 256 B buffer | Unicorn `chksum32` changed `0xA0601FC0 -> 0x3F0CCB47` | **PASS** |
| `M-02` | `P1-04` (`V3` gate) | Patch `V2` (`0x40486094`) instead of `V3` (`0x40486228`) | `SetupMenuVersionUpCheck` still rejected SD `2.00.06` (`ret=1`) | **PASS** |
| `M-03` | `P1-06` (Entry Verifier override) | Shift `[0x3F00000C]=0x01000000` to `[0x3F000010]` | Reverted to 6 NAND read callbacks | **PASS** |
| `M-04` | `P1-07` (Hook 3 final check) | Leave `[0x3F000044]=0x3F9D` instead of `0x0000` | `0x4002A174(-1)` failed (`ret=1`, `0x0000 != 0x3F9D`) | **PASS** |
| `M-05` | `P1-07` (Hook 2 override) | Shift `[0x3F00C530]=0x01000000` to `[0x3F00C534]` | Reverted to NAND-read leg (`0x40029E68`, hits=1) | **PASS** |
| `M-06` | `P2-01` (`0x40000340` ABI) | Poison live `r6` (`0xDEAD0000`) at `0x40000340` | Faulted immediately (`UC_ERR_READ_UNMAPPED` at `0x40000344`) | **PASS** |
| `M-07` | `P2-04` (`[0x1000003C]` census) | Shift MMIO base `0x10000000 -> 0x10000004` | Base-tracked store scan returned `0` hits (vs `4`) | **PASS** |
| `M-08` | `P2-06` (Design B magic) | Partial RTC magic `(0xA5, 0x00)` | Rejected trigger -> fell through to `0x4000081C` (`ACCEPT`) | **PASS** |
| `M-09` | `P2-06` (Design B RTC addr) | Mutate trigger `0x4000F270` `mov r0, #0x48 -> #0x4A` | Rejected trigger -> fell through to `0x4000081C` (`ACCEPT`) | **PASS** |
| `M-10` | `P2-09` (Design C Group 0 base) | Mutate `0x400006CC` `add r1, r0, #0x9000 -> #0x8000` | Rejected trigger when buttons held (`REJECT_81C`) | **PASS** |
| `M-11` | `P2-09` (Design C Group 5 base) | Mutate `0x400006DC` `add r0, r0, #0xA000 -> #0xB000` | Rejected trigger when buttons held (`REJECT_81C`) | **PASS** |
| `M-12` | `P2-09` (Design C bit mask) | Mutate `0x400006D4` `tst r2, #0x20 -> #0x10` | Rejected trigger when PLAYBACK bit 5 (`0xDF`) held (`REJECT_81C`) | **PASS** |

---

## 5. Recommendations for Lead / Owner

1. **Keep Design C as the preliminary pick (and Design B as the clean fallback),** but amend T-513 §6.4 **before** any live Step 0 / Step 1 plan reaches the owner:
   - **Step 0 (pre-APP clock-gate check):** Require reading `[0x1000903C]` and `[0x1000A10E]` (released vs held) from a **pre-APP Context-1 `SPBoot>`** session (not only booted-APP PTP), because APP startup enables extra clock-gate bits (`[0x64]+=0x8000E112`, `[0x68]+=0x018C4220`, `[0x6C]+=0x000001F0`) not set by PA-0+UPD.
   - **Step 1 (stock-test image):** Explicitly include **`V3` (`0x40486228 -> 0xE3530000`, Stage-29 sum `0x9677 -> 0x9671`)** — plus `V1` if installed from stock `2.00.06` menu — so a false-negative test can still revert to genuine stock `2.00.06` `FPUPDATE.DAT` via the normal menu.
2. **Apply minor doc cleanups** in T-512 (`[0x400006C4, 0x40000720)` -> `[0x400006C8, 0x40000724)` for the unreachable cave; `0x401EB2F8` USB-vendor loader) and T-513 (`0x6977` 1 ms timer prescaler rather than `"magic 0x6977"`).
