# T-512 — Built-in Rescue Entry Study, Part 1: Recovery Feasibility from `SPBoot>` (Context 1 vs Context 2)

**Task:** T-512 (Linear `XHF-770`, Tier 0 offline read-only static analysis + Unicorn 2.1.4 CPU emulation).  
**Date:** 2027-01-02.  
**Validation errata (per `T-515` fresh-code validation, `research/validation/T-515-rescue-entry-validation.md`):** (1) In §§3.1/7.1, the 92-byte unreachable cave is `[0x400006C8, 0x40000724)` (`0x400006C4` is live `b 0x40000724`); (2) in §0, `0x401EB2F8` is `vndr/usb_vndr_0x76.c` (USB-vendor RAM image loader), not a general system reboot helper.  
**Scope:** Offline, read-only analysis of the hash-pinned Fujifilm X half (`X-HF1`) `2.00` firmware slices and composed PA-0 page. No Linear writes, no `firmware/` edits, no image builds, no live camera/UART/USB/SD operations.

---

## 0. Executive Verdicts

| Entry-State Context | Verdict | Grade / Basis | Summary |
|---|---|---|---|
| **Context 1 — Entry-Verifier Entry** (Designs B & C: entered from APP entry verifier `0x40000338..0x4000078C`, prior to APP handoff `0x4000078C -> 0x40000000`, same pre-APP phase as Dec 30) | **CONDITIONAL YES** | **CONFIRMED** (static + Unicorn 2.1.4 + Dec-30 live precedent for `SPBoot>` + `w l` + `cachef` + `j 0x40000200` + stock SD revert); **PROVISIONAL** (untested live: full 14.9 MB chunked `uartld` reliability and `[0x3F00000C]`/`[0x3F00C530]`/`[0x3F000044]` RAM-only boot) | **Recovery from an arbitrary bad modded APP in NAND IS FEASIBLE.** Pre-APP state is clean: L1[0] maps PA-0 (`0x0001D406`), GIC IDs 0..223 are quiesced, CodeSentry is disarmed by UPD `0x400874E8(0)`, HW timer ch3 is cleared by UPD `0x4007A840`, CPU1 is asleep, and header/driver-ctx/`.data`/`0x40E37C00` are intact. Stock APP (`14,910,464 B`) can be uploaded in verified `uartld`+`chksum` chunks (~21.6 min at 115200 baud), patched in RAM at `V3` (`0x40486228`) + Stage-29 sum (`0x40000BA4`) + RAM-only override (`[0x3F00000C]=0x01000000`, `[0x3F00C530]=0x01000000`, `[0x3F000044]=0x0000`), `cachef`'d, and booted via `j 0x40000200` into stock UI to run the standard SD `FPUPDATE.DAT` reinstall. |
| **Context 2 — Post-Handoff `thrMboot` Entry** (Design A: entered from `thrMboot` failure points `0x4000F290` stage-sum mismatch or `0x4000F35C` final-sum mismatch, AFTER accept tail, APP reset, `.bss` zeroing, `sysAppInit`, and ThreadX startup) | **NO** | **CONFIRMED** (static + Unicorn 2.1.4 proofs of 6 structural/runtime blockers) | **Infeasible as a safe rescue entry.** Direct `blx 0x31D8` **immediately Prefetch-Aborts (`PABT`)** because APP reset unconditionally unmaps `L1[0]` (`[0x3F004000]=0` + `TLBIMVA(0)` + `BPIALL`) at `0x40003B34 -> bl 0x40001840` before `sysAppInit`. Even with a custom remap/teardown stub: (1) active UART0 RX ISR IRQ 35 (`0x4002A468`) steals RX bytes from `[0x1000091C]` and Tick IRQ 29 (`0x4000CBE0`) preempts `SPBoot>`; (2) in Context 2b (`0x4000F35C`), CodeSentry was just armed (`0x4000F310 -> bl 0x4002AC00(2)`) covering BOTH `[0x40000000, 0x40000954)` and `[0x40001820, 0x40D5D7C0)` for all masters (`0xFFFF`); (3) accept tail already overwrote the NAND header at `[0x3F000000, 0x3F000674)` and zeroed `[0x40E37C00, 0x40E68880)` (destroying the 0x674-byte SRAM MMU/DRAMPAR3 source); (4) `.data` is mutated; and (5) concurrent `sysAppInit`, HW watchdog ch3 (`Cmd`/`Wdg`), peripherals/DMA, and (by Context 2b) CPU1/Linux boot may already be active. **Gate recommendation: proceed to Part 2 with Context 1 (Designs B & C) only; drop Context 2 (Design A).** |

**Key new discoveries & corrections to prior reports from T-512:**
1. **Unconditional `L1[0]` unmap in APP (`CONFIRMED`):** `0x40003B34 bl 0x40001840` zeroes `[0x3F004000]` and invalidates TLB for VA `0` on **every** APP boot before `tx_kernel_enter -> sysAppInit`. APP's own reboot helper (`0x401EB2F8`) must call `0x4000186C` (`[0x3F004000]=0x0001D406`) to re-map PA-0.
2. **Both Entry Verifier AND `thrMboot` re-read NAND above `0x40000` (`CONFIRMED`):** Under both UPD `:DEF_FW2` and PA-0 loads, `[0x3F00000C]` and `[0x3F00C530]` hold `blkSize = 0x40000` (`0x200` sectors). Thus **both** `0x40000338` (entry verifier) and `0x40029E04` (`thrMboot` Hook 2) re-read every sector `>= 0x200` from NAND, overwriting any RAM-uploaded stock APP unless `[0x3F00000C]=0x01000000`, `[0x3F00C530]=0x01000000`, AND `[0x3F000044]=0x0000` (because RAM-only mode never increments `[0x40000C40]`, leaving it `0x0000`).
3. **Correction to T-364 on CodeSentry (`CONFIRMED`):** `0x4002AC00(2)` passes **end addresses**, not sizes, and arms **TWO** write-protect regions (not one): Region 0 = `[0x40001820, 0x40D5D7C0)` (regs `base=0x00001820`, `limit=0x00D5D7B0`, `w_mask=0xFFFF`) AND Region 1 = `[0x40000000, 0x40000954)` (regs `base=0x00000000`, `limit=0x00000950`, `w_mask=0xFFFF`), because `0x40000954 >> 30 == 1` (T-364 misstated `0 != 1`). Furthermore, UPD explicitly disarms CodeSentry via `0x400874E8(0)` at `0x4000F1C8` right before DMA-copying APP to `0x40000000`.

---

## 1. What was NOT emulated or tested

- **No live camera, UART, SD, USB, NAND, or flash execution was performed.** Everything here is offline static disassembly + Unicorn 2.1.4 CPU-only emulation against the four hash-gated files.
- **Live `uartld` throughput and RX FIFO overrun margin at 115200 baud over 14.9 MB (~21.6 min)** were NOT tested on hardware. UART0 hardware FIFO depth, host USB-serial pacing/jitter, and physical signal integrity over 21.6 min are unmodeled (`PROVISIONAL`).
- **Live boot with RAM-only overrides (`[0x3F00000C]=0x01000000`, `[0x3F00C530]=0x01000000`, `[0x3F000044]=0x0000`)** was NOT tested on hardware. Unicorn proved Entry Verifier `0x40000338`, Hook 2 `0x40029E04`, and Hook 3 `0x4002A174`, and static pool census proved all APP references to `0x40000C80`/`0x40000E80` lie inside `accept-tail + multiboot_nand.c`, but full-OS runtime (ThreadX, LCD, SD driver, Fujifilm update app) was NOT emulated end-to-end.
- **CodeSentry live silicon behavior:** Unicorn verified every register write of `0x4002AC00(2)` and `0x4002AC00(0)`, but **hardware AXI poison/bus-hang semantics, whether `[0x10015878]`/`[0x10015873]` have any undocumented lock bits, and whether `0x4002AC00(0)` safely disarms CodeSentry from `SPBoot>` in Context 2b** are NOT proven on live silicon (`PROVISIONAL` / `UNKNOWN`).
- **Hardware MMU/caches/CP15/GIC/timers/ThreadX scheduling** were NOT modeled inside Unicorn (CP15 TLBI/BPIALL instructions were NOP'd in the `0x40001840`/`0x4000186C` helper tests; OS locks and `printf` were stubbed at function boundaries).
- **Pre-existing T-465 IRQ-vector caveat in Context 1 stands:** at Context 1, `VBAR=0x40000000` points at uninitialized APP vectors (`0x400018A0 -> 0x40003CA0`); UPD handoff quiesces GIC IDs 0..223 before clearing `CPSR.I`, but IDs `>= 224` and FIQ state remain `UNKNOWN` statically (mitigated empirically by Dec-30 live rescue sitting cleanly at `SPBoot>`).
- **Indirect / computed-address callers** (e.g., function-pointer tables, non-literal ADD chains) are blind spots of all direct-branch and literal-pool scans.

---

## 2. Provenance & Verification Script

All four primary inputs are verified fail-closed (exit `2` on any size/SHA-256 mismatch) inside `scripts/disassembly/t512_spboot_recovery_check.py`:

| Input | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| APP (`2.00`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD (`2.00`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| PA-0 page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 (`0x10000`) | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

- **Address spaces:** APP and UPD both link at `VA = 0x40000000 + offset`; PA-0 uses `VA = PA = offset`. All ranges are end-exclusive `[start, end)`.
- **Checker:** `.venv/bin/python3 -B scripts/disassembly/t512_spboot_recovery_check.py` (Unicorn 2.1.4, Capstone 5.0.7) -> **`SUMMARY: 38 PASS, 0 FAIL`**, exit `0`, two consecutive runs byte-identical (`diff -q` clean).

---

## 3. Sub-Question 1(a): Getting Good Code into RAM

### 3.1 Method 1 — Patching the Loaded Image in RAM (`w l`, Dec-30 method)
- **Context 1 (`CONFIRMED`, BASIS: Dec-30 live execution + §4 below):** Works cleanly **only when** the bad mod is small and completely known, AND either (i) the bad bytes lie below `0x40000` (not re-read from NAND), OR (ii) can be bypassed after `.bss` zeroing via the 92-byte unreachable cave `[0x400006C4, 0x40000720)` (as on Dec 30), OR (iii) NAND re-reads are suppressed via `[0x3F00000C]`/`[0x3F00C530]`/`[0x3F000044]` (§4.3) and the bad words above `0x40000` are few enough to patch manually with `w l`. **Fails** when a bad mod corrupts many/unknown words above `0x40000`, corrupts `.data`, or breaks the verifier itself (which prevents Context 1 entry unless ROM load fails).
- **Context 2 (`CONFIRMED` negative, BASIS: §6.1, §6.2, §6.4):** Even if `SPBoot>` were reached, in-place patching **fails** because `[0x40E37C00, 0x40E38274)` was already zeroed by `.bss` zeroing, `[0x3F000000, 0x3F000674)` was overwritten with that SRAM code (destroying the NAND header), `.data` is mutated, and in Context 2b CodeSentry blocks writes into `[0x40000000, 0x40000954)` and `[0x40001820, 0x40D5D7C0)`.

### 3.2 Method 2 — Re-reading NAND from `SPBoot>` (PA-0 Command Table `0xD814`)
**Verdict: `CONFIRMED` — zero flash-writing commands exist in PA-0 `0xD814`, and NAND holds the bad modded APP so NAND-read commands cannot restore stock code (Check `1A-01..1A-03`).**

Complete 32-entry enumeration of PA-0 table `[0xD814, 0xDA14)` (16-byte stride: 8-byte name, `+8` handler PA, `+12` help string PA):

| # | Command | Handler | Brief behavior (verified from handler bytes & direct BLs) | Writes flash? |
|---:|---|---|---|---|
| 0 | `cachef` | `0xB6D8` | Cache clean/invalidate (`0x870` all, `0xB34` range) | No |
| 1 | `chksum` | `0xB2F4` | 32-bit LE word sum over `[addr, addr+size)` (§3.3) | No |
| 2 | `clkdump` | `0xB498` | Dumps clock registers via `0x31F0` | No |
| 3 | `clktree` | `0xBD68` | Prints clock tree via `0x2700` & `0xD07C..0xD3F8` | No |
| 4 | `cpuinv` | `0xB658` | D-cache invalidate range | No |
| 5 | `cpuwb` | `0xB5D8` | D-cache writeback range | No |
| 6 | `dump` | `0xC930` | Memory hex+ASCII dump via `0xC7AC -> 0x31F0` | No |
| 7 | `emmcid` | `0xBC6C` | Reads/prints eMMC ID (`0x86F0`/`0x88EC`) | No |
| 8 | `etfdump` | `0xAFA0` | Prints ETF/trace dump via `0x2700` | No |
| 9 | `fill` | `0xC958` | RAM fill via `0xC7AC` | No |
| 10 | `gicdump` | `0xB450` | Dumps GIC registers via `0x31F0` | No |
| 11 | `help` | `0xB0A4` | Prints command table help strings via `0x2700` | No |
| 12 | `j` | `0xB97C` | Parses base-0 address (`0xC9C0`), `blx r0` (no endptr check) | No |
| 13 | `loadfw` | `0xBC04` | **STRUCK (T-465):** reads header + 1st `0x40000` block, invokes `dst+0x200` callback; never cleanly reloads full APP and returns | No |
| 14 | `memcpy` | `0xBB9C` | RAM copy `memcpy <dst> <src> <size>` via `0x2B84` | No |
| 15 | `nandblk` | `0xBB48` | Valid-block scan `0x4D78`, prints `1st valid block at fw sect %u\n` | No |
| 16 | `nandid` | `0xB4E8` | NAND read-ID (`0x3AD4`/`0x3B64`), prints ID/chip/page/spare/block | No |
| 17 | `nandrd` | `0xBA94` | Calls `0x3B64` then `[ctx+0x1c](addr, page, num, 0)` (read-only), prints `NandRd chksum:%04x\n` | No |
| 18 | `r` | `0xC978` | Memory read (`r [b\|w\|h\|l] [<saddr> [<size_bytes>]]`) via `0xC7AC` | No |
| 19 | `ramcpu` | `0xB758` | DRAM CPU memory test | No |
| 20 | `ramdma` | `0xAF74` | DRAM DMA memory test | No |
| 21 | `rampara` | `0xBA64` | Validates/prints DRAMPAR3 at `<addr>` | No |
| 22 | `ramsize` | `0xB1C4` | Prints DRAM size (`[0x10015872]`) | No |
| 23 | `regdump` | `0xC4F0` | Dumps SoC register banks (`0xC050`) | No |
| 24 | `rtcreg` | `0xB9AC` | Reads/writes RTC registers (`0xAB64`/`0xAC4C`) | No |
| 25 | `search` | `0xC968` | Memory pattern search via `0xC7AC` | No |
| 26 | `spiid` | `0xB4B8` | Reads/prints SPI ID (`0x61E0`) | No |
| 27 | `stkdump` | `0xB410` | Dumps stack via `0x31F0` | No |
| 28 | `tlbdump` | `0xB3D0` | Dumps L1 page table at `0x3F004000` via `0x31F0` | No |
| 29 | `uartld` | `0xBCD4` | Raw UART0 RX byte loader into RAM (§3.3) | No |
| 30 | `usbld` | `0xB0F4` | Enables USB PHY/vendor handler (`0xB54`/`0x8224`/`0x722C`), returns; host protocol `UNKNOWN` (T-465) | No (in body) |
| 31 | `w` | `0xC9B0` | Memory write (`w [b\|h\|w\|l] <addr> <val>`) via `0xC5AC` | No |

Because NAND itself contains the bad modded APP, `nandrd`/`nandblk`/`nandid` cannot recover stock code, and `loadfw` stays struck.

### 3.3 Method 3 — Uploading Genuine Stock APP with `uartld` (`0xBCD4`) + `chksum` (`0xB2F4`)
- **`uartld` (`0xBCD4..0xBD64`, `CONFIRMED`, Checks `1A-04..1A-06`, `1A-10..1A-12`):**
  - Parses `argv[0]` via base-0 `0xC9C0` (`0x` prefix required) into destination pointer `r7`; sets `r4=0` (received-any flag), `r5=0` (byte count), `r6=0` (last timestamp), `r8=[0xBD60]=0x001E8480` (2,000,000 µs = 2.0 s).
  - Inner loop (`0xBD0C`): calls `getc` (`0x2DB4`), which executes `ldrb r2, [0x10000911]; and r2, r2, #2; ldrbne r0, [0x1000091C]; mvneq r0, #0`. **No RX overrun, framing, or parity error bits are ever checked.**
  - On byte (`r0 != -1`): `0xBD18 strb r0, [r7], #1`, updates `r6 = timer_us()` via `0x2D18` (`mrrc p15, #0, r2, r3, c14` CNTPCT_lo divided by 27 via magic `0x2F684BDB` -> microseconds at 27 MHz), increments `r5`, sets `r4 = 1`, loops.
  - On no byte (`r0 == -1`, `0xBD2C`): if `r4 == 0` (**zero bytes received**), branches back to `0xBD0C` **forever** (no timeout until the first byte arrives; Unicorn `1A-11`). Once `r4 != 0`, computes `now - r6`; if `<= 0x1E8480` (`bls 0xBD08`), continues polling; if `> 0x1E8480`, prints `"Load %u bytes\n"` (`0xF4A8`) and returns `0` (Unicorn `1A-10`, boundary `0x1E8480` vs `0x1E8481` verified).
  - **Properties:** No length bound, no hardware flow control, no checksum. At 115200 baud 8N1 (10 bits/byte = 11,520 B/s max), full stock APP (`14,910,464 B`) takes **1,294.31 s ≈ 21.57 min** (plus 2 s idle exit per chunk).
  - **Overrun risk (`PROVISIONAL`):** Each RX byte arrives at ≥86.8 µs intervals while the `uartld` poll loop is ~25 instructions (<<1 µs). In **Context 1** (GIC IDs 0..223 quiesced, single-threaded), CPU polling easily outruns 115200 baud, though hardware FIFO depth and host USB-serial burst jitter are untested. In **Context 2** (with IRQs active), UART0 ISR `0x4002A468` steals RX bytes outright (§6.5).
- **`chksum` (`0xB2F4..0xB3CC`, `CONFIRMED`, Checks `1A-07..1A-09`):**
  - Syntax: `chksum <addr> <size>` (base-0 via `0xC9C0`; if `argc <= 1`, defaults to `addr=0x40000000`, `size=0x100000`).
  - Algorithm (word-for-word `0xB338..0xB3B4`, verified in Unicorn `1A-07`/`1A-08`): computes `end = start + size`, sums all aligned 32-bit little-endian words over `[start & ~3, end & ~3)`, adds the low `end & 3` bytes of `[end & ~3]`, subtracts the low `start & 3` bytes of `[start & ~3]` (all mod `2^32`).
  - Output format (`0xF26C`): `chksum32(0x%08x, %u) is 0x%08x.\n`.
  - **Chunked verification (`CONFIRMED` algorithm / `PROVISIONAL` live UX):** Uploading stock APP in chunks (e.g., 256 KB or 512 KB via `uartld <chunk_va>`) followed by `chksum <chunk_va> <chunk_len>` cleanly verifies every chunk: any dropped byte shifts every subsequent 32-bit word and produces a completely different 32-bit sum (Unicorn mutant `1A-09`), allowing single-chunk retransmission without restarting a 21.6-minute upload.
- **Stock Version Gate `V3` (`0x40486228`, `CONFIRMED`, Checks `1A-13`, `1A-14`, `1B-03`):**
  - In `SetupMenuVersionUpCheck` (`0x404861F8..0x4048626C`), when SD `FPUPDATE.DAT` is genuine stock `2.00.06` (`[r4+7]=2`, `[r4+8]=0`, `[r4+9]=6`), `0x40486228: 0xE3530006` (`cmp r3, #6`) followed by `0x4048622C: bls 0x4048624C` **rejects** the reinstall (`ret=1`, `OlderVer` error `8/5`; Unicorn `1A-14`).
  - Patching **only** `0x40486228` to `0xE3530000` (`cmp r3, #0`) makes `6 > 0` fall through to `0x40486230` (`ret=0`, accept; Unicorn `1A-14`). (`V2` at `0x40486094` `mov r2, #6` is only formatted into the UI string `"2.0006"` at `0x404860B4..0x404860C0` and is never compared by the `OlderVer` gate.)
  - **Exact checksum deltas (`CONFIRMED`, Check `1B-03`):** `0x40486228` lies in Stage 29 (`[0x3FFE00, 0x66C000)`). Changing byte `0x06 -> 0x00` lowers the 16-bit byte sum by **-6**:
    - Stage-29 expected sum `[0x40000BA4]`: **`0x00009677` -> `0x00009671`** (`-6`).
    - Stock `checksum2` (`[0x40000, 0xE38400)`): **`0x3FA3` -> `0x3F9D`** (`-6`) — *important caveat in §4.3: for RAM-only boot from `SPBoot>`, `[0x3F000044]` must be `0x0000` (not `0x3F9D`), because RAM-only mode never increments `[0x40000C40]`.*

---

## 4. Sub-Question 1(b): Do Entry Verifier and `thrMboot` Re-Read APP Sectors from NAND?

**Short answer (`CONFIRMED`): YES — on stock header/context values (`blkSize = 0x40000`), BOTH the entry verifier (`0x40000338`) AND `thrMboot` (`0x4000F064` via Hook 2 `0x40029E04`) re-read EVERY sector `>= 0x200` (`>= 0x40000`) from NAND into RAM, overwriting an uploaded stock APP with the bad NAND APP. Patching three SRAM fields (`[0x3F00000C]`, `[0x3F00C530]`, `[0x3F000044]`) eliminates 100% of NAND re-reads AND passes all 6 stage checks plus the final checksum.**

### 4.1 UPD APP Load Path vs PA-0 Direct Load Path (`CONFIRMED`, Checks `1B-04`, `1B-05`)
- **UPD path (`0x400007F4 -> 0x40010C70 / 0x4000F1AC -> 0x40012100`, and `0x40000888 -> 0x40000994 ":DEF_FW2" -> 0x4000F270`):**
  - For `:DEF_FW2` (`r4 = 0x02000000`, bit 31 = 0), `0x4000F6C0 bge 0x4000F6F4` skips the single-block multiboot clamp (`:MB_FW1`/`:MB_FW2` only). UPD allocates a full-image buffer (`r5 = 0xE38400` bytes), reads the entire APP from NAND, verifies its checksum, copies the `0x4000`-byte header to `0x3F000000` (`0x4000F200`), runs `0x400874E8(0)` (CodeSentry disarm), and in `0x400123DC` DMA-copies the entire `0xE38400`-byte APP to `0x40000000` before calling `0x40000200`.
  - **Crucially:** UPD contains **zero** references to `[0x3F00C500..0x3F00C580)` (Check `1B-04`). Thus `[0x3F00C530]` (`[0x3F00C514 + 0x1C]`) retains the value PA-0 `0x392C` wrote when PA-0 initialized NAND: `blkSize = 0x40000` (256 KB = `0x200` sectors). Likewise, the header at `[0x3F00000C]` holds `blkSize = 0x40000`.
- **PA-0 direct load path (`0x5208`):** Loads only 1 block (`blkSize = 0x40000` = `0x200` sectors) to `0x40000000`, leaves `[0x3F00000C] = 0x40000` and `[0x3F00C530] = 0x40000`, and calls `0x40000200`.
- **Accept tail `0x40000878`:** Copies `0x200` B `[0x3F000000] -> [0x40000C80]`, copies `0x24` B `[0x3F00C518] -> [0x40000E80]` (so **`[0x3F00C530]` -> `[0x40000E98]`**), zeroes `[0x40000C00]` (stage sum accumulator), and copies `[0x40000ADC]` (`AD+0xC`) -> `[0x40000C40]` (final checksum2 accumulator).

### 4.2 Decode of All Four `thrMboot` Hooks `[0x40000BC0..0x40000BD0)` (`CONFIRMED`, Checks `1B-05..1B-07`)
Installed by `0x40000918` in the accept tail:
1. **Hook 0 (`[0x40000BC0] = 0x40029DBC`):** Callback registrar; locks OS (`0x4000C30C`), stores callback/arg in `[0x40E4B39C + 4/+0xC]`, immediately invokes callback if `[+8] != 0`.
2. **Hook 1 (`[0x40000BC4] = 0x40029314`):** Called at `thrMboot` entry (`0x4000F084`). Translates PA-0 NAND driver function pointers copied into `[0x40000E80 + 0x1C/+0x20]` (`0x3CD0/0x4AAC/0x4654` -> APP `0x40028DC4/0x400299D0/0x40029578`; `0x37E8/0x3A30/0x421C` -> APP `0x400294F0/0x40029468/0x40029B9C`), and if `[0x10000100]==0` enables NAND pin-mux bits in `[0x10000180/0x184]`.
3. **Hook 2 (`[0x40000BC8] = 0x40029E04`, sector loader — called via `0x4000EFE4(start_sec, num_sec)`):**
   - Loads `r4 = [0x40000E98] >> 9` (`[0x3F00C530] >> 9` = `blkSize_sectors`).
   - **RAM-only leg (`0x40029E18..0x40029E64`):** If `start_sec < r4`, sums `r5 = min(num_sec, r4 - start_sec)` sectors directly from DRAM `0x40000000 + start_sec * 512` via 16-bit byte sum `0x40057D40`, adds into `[0x40000C00]`, decrements remaining `r7 -= r5`. **If `r7 == 0`, returns immediately at `0x40029E64 beq 0x4002A154` with ZERO NAND accesses and WITHOUT modifying `[0x40000C40]`.**
   - **NAND-read leg (`0x40029E68..0x4002A150`):** If `r7 > 0` (which happens whenever `start_sec + num_sec > r4` — i.e., **every** sector of stages 11/23/28/29/32 when `r4 = 0x200`!), reads the remaining sectors from NAND into `0x40000000 + start_sec * 512` (**overwriting RAM!**) and adds their 16-bit sum into **both** `[0x40000C00]` AND `[0x40000C40]`.
4. **Hook 3 (`[0x40000BCC] = 0x4002A174`, checksum verifier):**
   - **Stage mode (`r0 != -1`, called at `0x4000F250`):** Loads `r1 = [0x40000C00]` (halfword), zeroes `[0x40000C00]`, compares `r1 == r0` (or `r0 == 0x88888888`). Match -> returns `0`; mismatch -> prints `chksum: %04x != %04x\n`, returns `1` -> `thrMboot` prints `stg%d chksum err\n` and hangs at `0x4000F290`.
   - **Final mode (`r0 == -1`, called at `0x4000F328`):** Reads `[0x10004054]` via `0x40057DCC`; selects header `+0x44` if bit 1 == 0 (FW1) or `+0x48` if bit 1 == 1 (FW2) from `[0x40000C80]`; compares against `r1 = [0x40000C40]` (halfword). Match -> returns `0`; mismatch -> returns `1` -> `thrMboot` prints `final chksum err\n` and hangs at `0x4000F35C`.

### 4.3 Preventing ALL NAND Re-Reads & Passing Final Checksum (`CONFIRMED` in Unicorn, Checks `1B-06..1B-09`)
- **Entry Verifier (`0x40000338`)** also checks `sec < ([0x3F00000C] >> 9)` at `0x4000044C`: with stock `[0x3F00000C] = 0x40000`, it re-reads Stage-9 sectors `>= 0x200` from NAND via `0x400008E8 -> PA-0 0x4E34` and accumulates their sum into `[0x40000ADC]`.
- **Three-field RAM-only override:**
  1. `[0x3F00000C] = 0x01000000` (16 MiB -> `r5 = 0x8000 > 0x71C2`): Entry Verifier sums 100% of Stage 9 from RAM with **0 NAND reads** (Unicorn `1B-08b`), leaving `[0x40000ADC] = 0` -> copied to `[0x40000C40] = 0`.
  2. `[0x3F00C530] = 0x01000000` (copied to `[0x40000E98]` -> `r4 = 0x8000 > 0x71C2`): Hook 2 sums 100% of stages 11/23/28/29/32 + hole from RAM with **0 NAND reads** (Unicorn `1B-06`), keeping `[0x40000C40] = 0`.
  3. `[0x3F000044] = 0x0000` (16-bit halfword; and `[0x3F000048] = 0x0000` if `[0x10004054] & 2` is set): Hook 3 final check compares `[0x40000C40] (0x0000) == [0x40000C80 + 0x44] (0x0000)` -> **PASS** (Unicorn `1B-07`).
- **Side-effect check (`1B-09`):** All 3 pool refs to `0x40000C80` and all 9 pool refs to `0x40000E80` across the entire 14.9 MB APP lie strictly inside accept-tail `0x40000878` and `multiboot_nand.c` (`0x40028900..0x4002A200`). Once `thrMboot` completes without NAND reads, neither overwritten `blkSize` is read by any other APP module (scoped to direct pool refs).

### 4.4 Complete Stage-Sum & Header Field Table (`CONFIRMED`, Checks `1B-01..1B-03`)

| Field / Stage | VA | Stock `2.00.06` | RAM-Only Stock + `V3` Boot Value | Byte / Sector Coverage (`[start, end)`) |
|---|---|---:|---:|---|
| Stage 9 (entry verifier) | `0x40000B94` | `0x00008E05` | `0x00008E05` | `[0x20000,0xB9800)`, `[0x93DA00,0x98B200)`, `[0xADA200,0xAEE000)`, `[0xD5D600,0xD66400)`, `[0xE37A00,0xE38400)` |
| Stage 11 (+ hole) | `0x40000B98` | `0x0000BDE6` | `0x0000BDE6` | Hole `[0x98B200,0xADA200)` (`sec [0x4C59,0x56D1)`) + `[0xB9800,0xD3A00)`, `[0xAEE000,0xAF2200)`, `[0xD66400,0xD6CA00)` |
| Stage 23 | `0x40000B9C` | `0x0000CD8F` | `0x0000CD8F` | `[0xD3A00,0x1ED200)`, `[0xAF2200,0xB18400)`, `[0xD6CA00,0xD7AC00)` |
| Stage 28 | `0x40000BA0` | `0x0000D350` | `0x0000D350` | `[0x1ED200,0x3FFE00)`, `[0xB18400,0xB8F200)`, `[0xD7AC00,0xE03C00)` |
| Stage 29 (`V3` site) | `0x40000BA4` | `0x00009677` | **`0x00009671`** (`-6`) | `[0x3FFE00,0x66C000)` (contains `V3` `0x40486228`), `[0xB8F200,0xC20E00)`, `[0xE03C00,0xE17C00)` |
| Stage 32 | `0x40000BA8` | `0x0000B757` | `0x0000B757` | `[0x66C000,0x93DA00)`, `[0xC20E00,0xD5D600)`, `[0xE17C00,0xE37A00)` |
| Header `blkSize` | `0x3F00000C` (→`0x40000C8C`) | `0x00040000` | **`0x01000000`** | RAM-vs-NAND threshold for Entry Verifier (`0x40000338`) |
| Driver ctx `blkSize` | `0x3F00C530` (→`0x40000E98`) | `0x00040000` | **`0x01000000`** | RAM-vs-NAND threshold for `thrMboot` Hook 2 (`0x40029E04`) |
| Header `checksum1` | `0x3F000042` (→`0x40000CC2`) | `0x3828` | unchanged (not checked after `0x5208`) | `[0x00000, 0x40000)` |
| Header `checksum2` | `0x3F000044` (→`0x40000CC4`) | `0x3FA3` (`0x3F9D` w/ V3 in NAND) | **`0x0000`** (RAM-only `[0x40000C40]==0`) | Hook 3 final check (`+0x48` if `[0x10004054] & 2`) |

---

## 5. Sub-Question 1(c): CodeSentry (Finding F119, `0x10015000` / `0x3F00F000`)

### 5.1 Complete Call Census & Boot Timeline (`CONFIRMED`, Checks `1C-01`, `1C-02`, `1C-06`)
Direct-branch census of CodeSentry programming functions:
- **UPD `0x400874E8` (-> `0x4006A064` -> `0x40069ECC`):** Called ONLY at `0x400010BC` (`r0=0`) and `0x4000F1C8` (`r0=0`, inside `"boot"` task `0x4000F1B0` right before DMA-copying APP to `0x40000000`). Both calls pass `r0 = 0` (**DISARM**). Separately, UPD `0x4006AC8C..0x4006ACB8` sets/clears `[0x10015860]` bits `0x22` around a flash-related block (`PROVISIONAL` semantics).
- **APP `0x4002AC00` (-> `0x40058EF8` -> `0x40058D8C`):** Called ONLY at:
  1. **`0x4000F310` (`thrMboot`):** `mov r0, #2; bl 0x4002AC00` — executes **immediately after** the stage loop (`11/23/28/29/32`) finishes and **immediately before** the final checksum check (`0x4000F328`).
  2. **`0x400BC244` (`sp5k_sys_cfg_set.c`):** runtime API `sel == 5`, called only on explicit system config call.
- **APP `0x403079BC` (-> `0x40307A5C b 0x40058EF8`):** CLI command **`memlock`** (node `0x40DF9674`), not called automatically at boot.

### 5.2 Exact Registers Programmed by `0x4002AC00(2)` (`CONFIRMED` in Unicorn, Checks `1C-03..1C-05`)
Unicorn emulation of `0x4002AC00(2)` -> `0x40058D24` + `0x40058EF8` -> `0x40058D8C` proves exact hardware writes (correcting T-364's single-region / size misreading):
- Auxiliary config (`0x40058D24`): `[0x10015886]` (halfword) = `0x0001`; `[0x10015871]` (byte) = `0x0F`.
- First-time IRQ/control init (`0x40058DDC..0x40058E04`): registers GIC IRQ `0xC1` (`193`) -> `0x40001B10`; writes `[0x10015800] = 0x1B`, `[0x10015808] |= 0x1B`.
- **Region 0 (`0x4002AC20..0x4002AC3C`):** `start = 0x40001820`, `end = 0x40D5D7C0` (`bic #0x4000000F` / `(end & ~0x40000000) - 1 & ~0xF`):
  - `[0x10015888] = 0x00001820` (base), `[0x1001588C] = 0x00D5D7B0` (16-byte inclusive limit -> **VA `[0x40001820, 0x40D5D7C0)`** = entire APP `.text`+`.rodata`)
  - `[0x10015878] = 0xFFFF` (write-protect ALL masters incl. CPU), `[0x10015880] = 0x0000` (read-protect none).
- **Region 1 (`0x4002AC40..0x4002AC68`):** `0x40000954 >> 30 == 1` (branch `popne` NOT taken!), `start = 0`, `end = 0x40000954`:
  - `[0x10015890] = 0x00000000` (base), `[0x10015894] = 0x00000950` (16-byte inclusive limit -> **VA `[0x40000000, 0x40000954)`** = vectors, trampoline, verifier, accept tail)
  - `[0x1001587A] = 0xFFFF` (write-protect ALL masters incl. CPU), `[0x10015882] = 0x0000` (read-protect none).
- **Enable byte:** `[0x10015873] = 0x03` (bits 0 and 1 enabled).

### 5.3 Armed State & Disarm Safety Across Entry Contexts

| Context | CodeSentry Armed? | Effect of `SPBoot>` Writes to `0x40000000..0x40D5D7C0` | Disarm / Reset |
|---|---|---|---|
| **Context 1** (entry verifier) | **NO** (`CONFIRMED`: UPD `0x4000F1C8` ran `0x400874E8(0)` clearing W/R masks to `0x0000`; `0x4000F310` has not run) | Safe — all DRAM writes (`uartld`, `w l`) succeed freely | Already disarmed |
| **Context 2a** (`thrMboot` stage mismatch `0x4000F290`) | **NO** (`CONFIRMED` on boot path: `0x4000F310` has not executed yet; `0x400BC244` is not on the boot path) | Safe with respect to CodeSentry (still blocked by §6 hazards) | Not yet armed |
| **Context 2b** (`thrMboot` final mismatch `0x4000F35C`) | **YES — ARMED** (`CONFIRMED`: `0x4000F310 bl 0x4002AC00(2)` just ran!) | **VIOLATES Region 0 & Region 1 (`w_mask=0xFFFF`).** Writes via `uartld 0x40000000` or `w l 0x40486228` hit CodeSentry (`[CodeSentry ERR]` / AXI poison / hang — `PROVISIONAL` on exact bus stall vs IRQ behavior; Finding F119) | Software disarm `0x4002AC00(0)` (Unicorn `1C-04`: zeroes `[0x10015878/7A/80/82]`) matches UPD's pre-handoff disarm (`CONFIRMED` in bytes), but safe live disarm from `SPBoot>` in Context 2b is **PROVISIONAL / UNPROVEN**. Hardware power-cycle reset clears volatile MMIO state (`PROVISIONAL` — standard volatile register assumption). |

---

## 6. Sub-Question 1(d): Partial-APP State Left Behind (7 Subsystems, Context 1 vs Context 2)

| # | Subsystem | Context 1 (Entry-Verifier Entry) | Context 2 (`thrMboot` Entry) | Grade & Check |
|---|---|---|---|---|
| **1** | **`.data` / `.bss` & `0x40E37C00`** | Intact. Accept tail has not run; `0x40E37C00..0x40E38274` (`0x674` B of SRAM MMU-disable/enable + `DRAMPAR3` code) and `.data` `[0x40D5D7C0, 0x40E37C00)` are untouched. | **DESTROYED / DIRTY.** Accept tail `0x400005F0` copied `0x40E37C00 -> 0x3F000000`, then `0x40000684..0x400006C0` **zeroed `[0x40E37C00, 0x40E68880)`** (wiping the `0x674` B SRAM-code source!). Re-entering `0x40000200` without restoring `0x40E37C00..0x40E38274` copies all zeroes to `0x3F000000`. `.data` is already mutated by APP reset + ThreadX + `sysAppInit`. | **CONFIRMED** (`1D-01`) |
| **2** | **PA-0 SRAM `[0x3F000000, 0x3F010000)`** | Intact: NAND header `[0x3F000000, 0x3F004000)`, L1 table `[0x3F004000, 0x3F008000)`, `"SPBoot>"` template/line editor `[0x3F00C000, 0x3F00C511)`, driver context `[0x3F00C514, 0x3F00C57C)`. | **PARTIALLY DESTROYED:** `[0x3F000000, 0x3F000674)` overwritten by SRAM MMU/DRAMPAR3 code (**destroying NAND header**; `0x200` B snapshot exists at `0x40000C80`); `[0x3F004000]` L1[0] zeroed (item 4); `[0x3F006000, 0x3F006800)` overwritten with L2 tables; `[0x3F00E000, 0x3F00E700)` zeroed; `[0x3F00F800, 0x3F010000)` used as APP CPU0 stacks. `[0x3F00C000, 0x3F00C870)` is NOT directly written by reset/`sysAppInit`/`thrMboot` (APP SRAM heap `0x40070C08` is only called by `sramexec` `0x40049034/114/1E4`). | **CONFIRMED** (`1D-02`, `1D-05`) |
| **3** | **Stacks** | UPD `"boot"` task stack (`0x10000` = 64 KB argument); ample headroom. APP reset (`0x40000EC0`) resets `sp = 0x3F010000` cleanly on accept. | `thrMboot` ThreadX stack is only **`0x700` B (1792 B)** (`0x4000F3EC`). `thrMboot` frame (96 B) + `SPBoot>` chain (`0x31D8` 8 B + `0x2DF8` 48 B + `0xC500` 24 B + `dump 0x31F0` 64 B / `uartld` 24 B / `chksum` 16 B + `printf 0x2700` 96 B + `strtoul` 48 B) ≈ 432 B — fits once, but leaves thin margin against nested calls or IRQ frames. | **CONFIRMED** (`1D-06`) |
| **4** | **MMU & Caches** | L1[0] = `0x0001D406` (PA-0 mapped RO at VA `0..1 MiB`), SCTLR `0x20C5187D`. `blx 0x31D8` works cleanly. | **FATAL BLOCKER:** APP reset `0x40001180 -> 0x400010A0` briefly maps L1[0] = `0x3F006001` (64 KB Large Page `0x5615`), then **`0x40003B34 bl 0x40001840` UNCONDITIONALLY zeroes `[0x3F004000] = 0` + `TLBIMVA(0)` + `BPIALL`** before `sysAppInit`. Direct `blx 0x31D8` from `thrMboot` **immediately Prefetch-Aborts (`PABT`)**. Requires calling `0x4000186C` (`[0x3F004000]=0x0001D406`) first. | **CONFIRMED** (`1D-02`, `1D-03`) |
| **5** | **IRQs** | UPD handoff disables/clears GIC IDs 0..223 (`0x4007F5A4`) before clearing `CPSR.I` (`INCONCLUSIVE` on IDs `>= 224` & uninitialized APP vectors per T-465; live-clean on Dec 30). | **FATAL BLOCKER:** `sysAppInit` installs Tick IRQ 29 (`0x4000CBE0`, `0x400034A8`) AND UART0 RX ISR IRQ 35 (`0x4002A468`, `0x400034D0`, `[0x10000810] |= 0x40000`) **BEFORE** creating `thrMboot` (`0x4000354C`). Unicorn `1D-04` proves `0x4002A468` loops draining `[0x1000091C]` into `0x4000E200` (ThreadX queue), **starving PA-0 polled `0x2DB4`**, while Tick IRQ 29 preempts `SPBoot>`. Requires `cpsid if` + GIC quiesce before entry. | **CONFIRMED** (`1D-04`, `1D-08`) |
| **6** | **CPU1 / Linux** | Asleep (UPD does not wake CPU1; `APP [0x40000060] = 0x4000148C` never reached). | CPU1 reset vector is `[0x40000060] = 0x4000148C` (`[CPU1]amp_boot_main`). All 7 `HceWiFi_LinuxBoot` (`0x405E6304`) callers lie in Stage 29 and `0x400083B4` caller lies in Stage 28. At early Context 2a (stages 11/23), CPU1 is still asleep; by late Context 2a (stage 29) and Context 2b (`0x4000F35C`), concurrent `sysAppInit -> appInit` may already have woken CPU1/Linux (`UNKNOWN` dynamically). | **CONFIRMED** (static placement) / **UNKNOWN** (late race) (`1D-07`) |
| **7** | **Watchdog** | Off (`CONFIRMED` under first-stage model: UPD `0x40001260 -> 0x4007A840` clears all 16 timer channel controls including ch3 `0x10000A30`; Dec-30 live-confirmed). | `sysAppInit` creates `Cmd` at `0x4000360C` (after `thrMboot` at `0x4000354C`), whose init tail `0x401EFD24 -> 0x401EF13C` creates ThreadX `"Wdg"` petting HW timer ch3 (`0x10000A30`). Because `sysAppInit` runs concurrently with `thrMboot`, HW ch3 may already be armed by Context 2a/2b (`UNKNOWN` dynamically) and would expire if `SPBoot>` masks IRQs/stalls ThreadX without explicitly stopping ch3 (`[0x10000A30]=0`). | **CONFIRMED** (boot order) / **UNKNOWN** (race) (`1D-08`) |

---

## 7. Sub-Question 1(e): Full End-to-End Recovery Routes (`loadfw` stays struck)

### 7.1 Context 1 Route (Entry-Verifier `SPBoot>` — Designs B & C): **FEASIBLE**

**Case A — Small, known bad mod (e.g., Dec-30 class):**
Use the Dec-30 proven `w l` route: patch expected stage sums (`[0x40000B94..0x40000BA8]`), neutralize the bad patch via `[0x400006C4..0x40000720)` (or patch `[0x3F00000C]`/`[0x3F00C530]`/`[0x3F000044]` + undo the bad words above `0x40000` in RAM), `cachef`, `j 0x40000200` -> stock UI -> SD menu reinstall of genuine stock `FPUPDATE.DAT` (`3c1c6629…`).

**Case B — Arbitrary / unknown bad modded APP in NAND (full stock RAM recovery):**
1. **Verify prompt & clean baseline** (at `SPBoot>`, `115200 8N1`, SD card contains genuine stock `FPUPDATE.DAT` `3c1c6629…`, zero `.brn`/`firmware*` files):
   - `r h 0x10004054 2` (confirm bit 1 = 0 for FW1; note if bit 1 = 1 for FW2).
   - `r l 0x3f00000c 4` (confirm stock `00040000`) and `r l 0x3f00c530 4` (confirm stock `00040000`).
2. **Upload genuine stock APP (`main-app_0x8FE3D20-0x9E1C120.bin`, `0xE38400` = 14,910,464 B) in verified chunks** (e.g., 28 × 512 KB + final `0x38400` B chunk; ~22.6 min total including 2 s idle exits):
   - For each chunk `(offset, size)`:
     - Send `uartld 0x40<offset>` + `\r`, stream the exact raw `size` bytes at 115200 8N1, wait >2 s for `Load <size> bytes`.
     - Run `chksum 0x40<offset> 0x<size>` and compare the printed `chksum32(...) is 0x%08x.` against the host-precomputed 32-bit LE word sum of that chunk. Retry only any mismatched chunk.
   - Optional final full-image check: `chksum 0x40000000 0xe38400`.
3. **Apply the 5 RAM patches** (4 words + 1 halfword; every address/value verified in §3.3 & §4.3):
   ```text
   w l 0x40486228 0xe3530000     # V3: cmp r3, #6 -> cmp r3, #0 (allow stock 2.00.06 SD reinstall)
   w l 0x40000ba4 0x00009671     # Stage-29 expected sum: 0x9677 - 6 = 0x9671
   w l 0x3f00000c 0x01000000     # Header blkSize = 16 MiB -> Entry Verifier 0 NAND reads ([AD+0xC]=0)
   w l 0x3f00c530 0x01000000     # Driver ctx blkSize = 16 MiB -> thrMboot Hook 2 0 NAND reads ([0x40000C40]=0)
   w h 0x3f000044 0x0000         # Header checksum2 = 0x0000 -> matches [0x40000C40]=0 in Hook 3 final check
   # (If [0x10004054] & 2 was 1 [FW2 mode], also run: w h 0x3f000048 0x0000)
   ```
4. **Readback verify all 5 patches** (`r l` / `r h`), then **flush caches**:
   ```text
   cachef                        # sync all caches (publishes uploaded code + V3 patch to I-cache)
   ```
5. **Boot the RAM-resident stock APP**:
   ```text
   j 0x40000200
   ```
   - Entry verifier (`0x40000338`) checks Stage 9 100% from RAM (`0x8E05 == 0x8E05`, 0 NAND reads), accept tail copies `0x40E37C00 -> 0x3F000000`, zeroes `.bss`, flushes/disables caches via ROM `0x788`, and boots `0x40000000`.
   - `thrMboot` (`0x4000F064`) verifies Stages 11, 23, 28, 29 (`0x9671`), 32 (`0xB757`) 100% from RAM (0 NAND reads), arms CodeSentry, passes final check (`0x0000 == 0x0000`), and finishes cleanly.
   - Camera boots into full stock Fujifilm UI.
6. **Permanent NAND restore via stock menu:** Insert/confirm SD card with genuine stock `FPUPDATE.DAT` (`3c1c6629…`), trigger Fujifilm's standard firmware update menu (`2.00 -> 2.00`; passes `SetupMenuVersionUpCheck` via `V3`). Camera reflashes genuine stock `2.00` to NAND and reboots cleanly on its own.

### 7.2 Context 2 Route (`thrMboot` Entry — Design A): **INFEASIBLE (`NO`)**
- Direct `blx 0x31D8` from `0x4000F290` / `0x4000F35C` **crashes immediately with `PABT`** (`L1[0]` unmapped).
- Even a heavy custom Design A teardown stub would have to: (1) execute `cpsid if`, (2) quiesce GIC IDs 0..223 and disable UART0 RX IRQ `[0x10000818]`, (3) stop HW timer ch3 `[0x10000A30]=0`, (4) call `0x4000186C` to re-map `L1[0]`, (5) call `0x4002AC00(0)` to disarm CodeSentry (unproven live in Context 2b), (6) stop any in-flight DMA/peripherals/CPU1, (7) upload all 14.9 MB of stock APP via `uartld` (mandatory because `.bss` zeroed `0x40E37C00` and `.data` is mutated), AND (8) reconstruct the destroyed NAND header at `[0x3F000000, 0x3F000200)` from `[0x40000C80, 0x40000E80)` before applying the §7.1 patches and jumping to `0x40000200` on a `0x700`-byte ThreadX stack.
- **Conclusion:** Context 2 adds massive unproved risk and hardware-teardown complexity for zero benefit over Context 1. **Built-in rescue entry (Part 2) must target Context 1 (Designs B & C) exclusively.**
