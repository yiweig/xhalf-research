# T-514 — Built-in Rescue Entry Study, Part 3: Forced NAND Load Failure & Interrupted Flash (Static Analysis)

**Task:** T-514 (Linear `XHF-772`, Tier 0 offline read-only static analysis).  
**Date:** 2027-01-02.  
**Scope:** Offline, read-only disassembly of the four hash-pinned Fujifilm X half (`X-HF1`) `2.00` firmware binaries. No Linear writes, no `firmware/` edits, no image builds, no live camera/UART/USB/SD operations, and **zero bench procedures, pin-shorting instructions, or hardware-faulting recipes**.

---

## 0. Executive Verdicts

### Side Question 1 — Forced NAND Load Failure at Power-On (Analysis Only)

| Window | Reaches `SPBoot>` (`0x31D8`)? | Grade & Basis | Key Entry-State Findings |
|---|---|---|---|
| **Window A** — Failure during PA-0 reserved-header read (`0x5040`, copy 0 **and** backup copy 1) **before** `0x1B68` | **YES** (via `0xBA4 -> 0x132C -> 0x1340 -> 0xF28 -> 0x31D8`) | **CONFIRMED** (`SQ1-01..SQ1-07`, `SQ1-09..SQ1-11`) | **DRAM is NOT initialized AND `0x40000000+` is UNMAPPED in the MMU.** PA-0 `0x4EC` enables MMU/caches (`SCTLR=0x20C5187D`) with `TTBCR=0x22` (`N=2, PD1=1` -> any VA `>= 0x40000000` faults!) and only maps PA-0 (`L1[0]=0x3F006001`), MMIO (`0x10000000..0x104FFFFF`), and SRAM (`0x3F000000..0x3F00FFFF`). `0x40000000` is mapped only inside `0x1B68 -> 0x65C` (`TTBCR := 0x21`). Writing to `0x40000000` in Window A Data-Aborts into `DEAD>`; DRAM recovery would first require uploading valid `DRAMPAR3` bytes into SRAM (e.g. `uartld 0x3f000200`) and running `rampara 0x3f000200` (`0xBA64 -> b 0x1B68`). Watchdog ch3 (`0x10000A30`) is armed by `0x134C bl 0xAF1C` if `RTC[0x53] & 0xF != 0`. |
| **Window B** — Failure during PA-0 FW/UPD load (`0x5208`) **after** `0x1B68` DRAM init | **YES** (always converges to `0x1340 -> 0xF28 -> 0x31D8`, even when `[0x10004054] & 0x100 != 0`, because PA-0's NAND FW2 fallback branch at `0xD30` is inverted `BNE` instead of `BEQ`) | **CONFIRMED** (entry/state/watchdog/MMU, `SQ1-07..SQ1-11`); **PROVISIONAL** (full `j 0x40000200` stock-APP boot without UPD — untested live) | **Cleanest PA-0-only rescue state:** DRAM IS initialized and mapped (`TTBCR=0x21`, `L1[0x400..]`), `[0x3F000000, 0x3F004000)` header and `[0x3F00C514, 0x3F00C57C)` driver ctx are populated, PA-0 `L1[0]` maps PA-0, and `VBAR` is untouched (reset default `0`, PA-0's safe null-table IRQ handler `0x1540` active with peripheral IRQs masked). **Watchdog hazard:** if `RTC[0x53] & 0xF != 0`, `0x134C bl 0xAF1C` arms HW timer ch3 (`0x10000A30=5`, prescaler `0x6977` = 1 ms tick, period `1000 * (RTC[0x53] >> 4)` ms = `0..15 s`), disarmable immediately with `w b 0x10000a30 0`. Full `uartld` stock APP + `V3` + 3-field override + `j 0x40000200` is statically viable (APP reset `0x40000EC0` sets up its own SP/MMU/VBAR/GIC), provided `[0x3F00001C]` (or `[0x3F000020]` if `[0x10004054]&2`) matches `0xE38400` and `[0x10004054]` bit 1 selects the intended slot. |
| **Window C** — Failure **after** UPD boots, during UPD's NAND read of APP (`0x40000888 -> 0x4000F270`) | **NO** (UPD has zero references to `0x31D8`) | **CONFIRMED** (`SQ1-12`, `SQ1-13`) | UPD `0x4000F270` prints `"%s read error\n"` or `"FW%d checksum error, expect %xh, real %xh\n"`, frees buffers, and **returns non-zero (`1`)** to `0x40000888`. UPD does **not** enter `SPBoot>`, does **not** loop-retry, and does **not** hang: UPD remains alive in ThreadX with its UART0 `"Cmd"` console (`0x40009C48`, `cmd>` prompt, no longer killed by an APP overwrite) and USB ISP target (`0x40010C70` / `0x40012100` / `0x4001111C`) initialized. |

### Side Question 2 — Interrupted Flash (On-Camera Updater Erase/Write/Commit Order)

| Question | Verdict | Grade & Basis | Summary |
|---|---|---|---|
| **What does the on-camera updater write & in what order?** | **Complete 10-step sequence mapped; UPD never written; FW2 skipped** | **CONFIRMED** (`SQ2-01..SQ2-09`) | From confirm OK (`0x404990E0 bl 0x40485D00`), `Setup_FwUpgradeProcess` sets backup drive = `H:` (volatile RAMDisk, drive `6`), clears bit 0, **and sets `[0x413E4684+8]` bit 1 = 1 (`damage FW1 checksum1` guard!)** via `0x400BBF50(0x15, 1) -> 0x405EFDBC`. `CardUpdate` (`0x405EFDDC`) then executes in strict order: **(1)** verify container sum `[0, 0x09E1D16A)`; **(2)** backup 21 HDR3 files (`A:\RO_RES\COLD.BIN` etc.) to `H:/IBACKUP`; **(3)** **`damage FW1 checksum1`** (`op-3`: sets `+0x42 = old_checksum1 + 2` in both header copies); **(4)** `op-0` size check + `op-1` header alloc (preserves damaged `+0x42` on `2.00 -> 2.00`) + format Disks A, B, C; **(5)** **`update Firmware1`** (`0x405EF18C`, APP `0xE38400` B): `op-2` alloc (no erase), sequential ascending **per-block erase-then-write** via `op-6` (`0x400C704C`, blocks 0..56) + `op-5` verify, then `op-3` committing `+0x1C/+0x44` while **keeping `+0x42 = new_checksum1 + 2` damaged**; **(6)** FW2 skipped (`fw2Off=0`, `updateFw2=0`); **(7)** write+verify Disk A (120 MiB) & Disk B (10 MiB); **(8)** write+verify `rawC` (`0xD40000` B Linux/`firstburn`); **(9)** `op-7` DRAMPAR3 (skipped if `Same !!`); **(10)** restore 21 HDR3 files from `H:/IBACKUP` -> **`restore FW1 checksum1`** (`0x405F1838`, `op-3` restores true `+0x42`). **First-stage UPD `[0x200, 0xA2C00)` is NEVER read or written.** |
| **Is an interrupted flash recoverable via `SPBoot>`, or does it brick?** | **Under PA-0 direct boot: `SPBoot>`-reachable across virtually the entire burn window, thanks to the `damage FW1 checksum1` guard & dual-copy header commit — BUT with a severe volatile calibration-loss hazard (`H:/IBACKUP`) and a 48-block `thrMboot` hang trap if `+0x42` is bypassed** | **CONFIRMED** (static code & checksum math, `SQ2-03..SQ2-10`); **PROVISIONAL** (NAND/power-cut physical tear behavior untested live) | Because `damage FW1 checksum1` corrupts `+0x42` by `+2` in both header copies **before** any flash erase and restores it **only after** FW1, Disk A/B, rawC, DRAMPAR3, and HDR3 restore finish, PA-0 `0x5208` fails `+0x42` on next cold boot and drops cleanly into `SPBoot>` (Window B state) for every mid-burn power cut (barring a 1/65536 torn-block-0 coincidence or `new_c1 == old_c1 + 2`, which cannot happen on `2.00->2.00` `0x3828 != 0x382A`). `op-3` (`0x400C808C -> 0x400C7394`) writes backup copy `phase^1` **first**, then active copy `phase` **second**, so a header-write tear always leaves one intact copy. **Two critical hazards:** **(a) Calibration loss (`CONFIRMED`):** 21 per-camera `A:\RO_RES\*` / `B:\USER_RES\*` files (`COLD.BIN`, `DEFTPXL*`, `BPCAP`, `LSCIQ`, etc.) are backed up only to **volatile RAMDisk `H:/IBACKUP`** before Disk A/B are formatted/overwritten — a power pull during steps 4–10 permanently wipes them from NAND! **(b) Stage-9 48-block gap if `+0x42` is bypassed (`CONFIRMED`):** `op-6` writes bottom-to-top without upfront erase, leaving the old tail `[0xE37A00, 0xE38400)` intact in block 56; Stage 9 covers only 9 of 57 blocks (`{0,1,2,36,37,38,43,53,56}`), so on any path that skips `+0x42` (e.g. `:MB_FW1` or `bit1=0`), a power pull in the other 48 blocks lets Stage 9 pass and **hangs `thrMboot` at `0x4000F290` (`b .`)**. |

**Key new discoveries & corrections from T-514:**
1. **Correction to T-465 §4.1 on `0x6977` (`CONFIRMED`, `SQ1-11`):** `0x6977` written to `0x10000A32` by PA-0 `0x2CEC` is **not** an arbitrary unlock magic — APP `0x4002A200..0x4002A22C` proves `+0xA02` is the 16-bit timer prescaler `(27,000,000 / (1e9 / period_ns)) - 1`, so `0x6977 = 26,999 = 27,000,000 / 1,000 - 1` sets a **1 kHz (1 ms) tick**, making `0xAF1C`'s `r1 = 1000 * (RTC[0x53] >> 4)` an exact **`0..15` second** watchdog timeout.
2. **PA-0 NAND FW2 fallback bug (`CONFIRMED`, `SQ1-08`):** Unlike SPI (`0x1074 beq 0x1340`), eSD (`0x11D4 beq 0x1340`), and eMMC (`0x12FC beq 0x1340`), PA-0's NAND arm at `0xD28..0xD30` tests `[hdr+0x20] == 0` with **`BNE 0xC70` (`1AFFFFCE`)** (inverted), so `0x5208(..., 0)` failure **always** falls through to `0x1340 -> SPBoot>` regardless of `[hdr+0x20]`.
3. **Built-in `damage FW1 checksum1` power-loss guard (`CONFIRMED`, `SQ2-03`, `SQ2-04`, `SQ2-06`):** `Setup_FwUpgradeProcess` (`0x40485E18`) explicitly sets `[0x413E4684+8] |= 2`, causing `CardUpdate` to intentionally corrupt header `+0x42` (`+2`) before any erase and restore it only after the entire update finishes.

---

## 1. What was NOT emulated or tested

- **No live camera, bench, UART, USB, SD, NAND, power-pull, or fault-injection testing was performed.** Every conclusion is offline static disassembly and deterministic byte/checksum verification against the four hash-pinned files.
- **No CPU/MMU/peripheral emulation was run for T-514** (T-512's Unicorn 2.1.4 proofs for `0x40000338`, `0x40029E04`, and `0x4002A174` are referenced only as context; all new claims here are static).
- **Hardware silicon behavior of timer channel 3 control byte `0x05` (`0x2CEC -> [0x10000A30]=5`) is unverified on silicon:** `0x2CEC` sets bit 0 (enable) and bit 2 (`0x04`) while leaving peripheral IRQs masked (`[0x10000818]=0xFFFFFFFF`), consistent with hardware watchdog reset mode, but reset-vs-IRQ wiring and exact expiry behavior on silicon are `PROVISIONAL` (no SoC datasheet).
- **Live value of `RTC[0x53]` (`0xAF00`/`0xAF1C`) on cold boot** on the owner's camera is `UNKNOWN` (not in supplied live dumps); therefore whether `0x134C bl 0xAF1C` actually fires on a PA-0 load failure is runtime-dependent, and Window A/B recovery must conservatively assume ch3 may be armed and disarm `[0x10000A30]` first.
- **Low-level NAND physical erase/program tear semantics** (e.g., partial page programming, ECC uncorrectable read return codes from `[dev+0x2C]` / PA-0 `0x4E34`, bad-block marking during power loss) were **not** modeled (`PROVISIONAL`).
- **Window B `j 0x40000200` boot without prior UPD init** was checked statically through APP trampoline/verifier/accept-tail/reset (`0x40000EC0`), but peripheral clock/GPIO/DRAM state differences between PA-0-only and PA-0->UPD boot (e.g., whether any hardware block initialized by UPD `0x40068D7C`/`0x400401A4` is assumed by APP) were **not** emulated or tested live (`PROVISIONAL`).
- **Indirect / computed-address callers** (function pointers, table-driven jumps) are a known blind spot of all direct-branch and literal-pool scans.
- **PA-0 ROM beyond `0x10000`** is outside the composed 64 KiB page and remains `UNKNOWN`.

---

## 2. Provenance & Deterministic Verification Script

All four primary inputs are hash-gated fail-closed (exit `2` on any mismatch) in `scripts/disassembly/t514_side_questions_check.py`:

| Input | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| APP (`2.00`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD (`2.00`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 (`0xA2A00`) | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| PA-0 page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 (`0x10000`) | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

- **Address spaces:** APP and UPD link at `VA = 0x40000000 + offset`; PA-0 uses `VA = PA = offset`. All byte ranges are end-exclusive `[start, end)`.
- **Verification run:** `.venv/bin/python3 -B scripts/disassembly/t514_side_questions_check.py` -> **`SUMMARY: 29 PASS, 0 FAIL`**, exit `0` (includes 1 positive-control group and 5 in-memory byte/address-base mutant controls; two consecutive runs verified byte-identical).

---

## 3. Side Question 1 — Forced NAND Load Failure at Power-On

*(Static code/state analysis only — zero hardware or bench procedure.)*

### 3.1 PA-0 Cold-Boot MMU, DRAM & NAND Sequence (`CONFIRMED`, `SQ1-01..SQ1-07`)

From PA-0 reset (`0x200`):
1. **CPU0 early reset (`0x2B4 bl 0x4EC`, `CONFIRMED`, `SQ1-01..SQ1-03`):**
   - `0x4EC..0x61C` **enables MMU and caches** (`ACTLR=0x6040`, `TTBR0=0x3F00404A`, `DACR=1`, `SCTLR=0x20C5187D` [M=1, C=1, I=1, Z=1, AFE=1]).
   - Maps **only three regions**:
     - VA `[0x00000000, 0x00010000)` -> PA-0 ROM via L1[0] = `0x3F006001` -> L2 `[0x3F006000, 0x3F006040)` (16 × `0x5615` 64 KiB Large Page).
     - VA `[0x10000000, 0x10500000)` -> MMIO via 5 × 1 MiB sections `0x10010417..0x10410417` at `[0x3F004400..0x3F004410]`.
     - VA `[0x3F000000, 0x3F010000)` -> SRAM via L1[0x3F0] = `0x3F006401` -> L2 `[0x3F006400, 0x3F006440)` (`0x3F005415`).
   - **DRAM `[0x40000000, ...)` is UNMAPPED:** `0x5F4 mov r3, #0x22; 0x5F8 mcr p15, #0, r3, c2, c0, #2` sets **`TTBCR = 0x22`** (`PD1=1`, `N=2`), restricting TTBR0 translations strictly to `[0x00000000, 0x40000000)`. Any read/write/fetch at `>= 0x40000000` raises a **Section Translation Fault (Data/Prefetch Abort)**.
   - PA-0 contains **zero** `VBAR` writes (`mcr p15,0,Rt,c12,c0,0` scan = `[]`, `SQ1-03`); `VBAR` remains at hardware reset default (`0`, `PROVISIONAL` on reset state -> PA-0 vectors `0x00..0x1C`).
2. **Media dispatch (`0x418 -> 0x6E4 -> 0xD9C -> 0x1324 bl 0xBA4`, `CONFIRMED`, `SQ1-04`):**
   - `0x470..0x488` disables GIC distributor and masks all peripheral IRQs (`[0x10000818]=0xFFFFFFFF`, `[0x1000081C]=0xFF`).
   - `0x6E4` copies the `"SPBoot>"` template into `[0x3F00C000, 0x3F00C168)` and zeroes `[0x3F00C168, 0x3F00C870)` (including PA-0's IRQ handler table `0x3F00C16C`).
   - `0xDAC bl 0x13A8` configures GIC priorities/targets and executes `0x1524 cpsie if`; `0xDBC bl 0x2D38` initializes UART0 at 115200 baud.
   - For the NAND strap (`[0x10000058] & 0xE0` not in `{0x60, 0x80, 0xA0, 0xC0, 0xE0}`), `0x1324 bl 0xBA4` runs the NAND boot arm; any non-zero return takes `0x132C bne 0x1340`.
3. **Inside NAND arm `0xBA4` (`CONFIRMED`, `SQ1-05..SQ1-08`):**
   - `0xBA8..0xBBC`: zeroes `[0x3F000000, 0x3F004000)`.
   - `0xBCC bl 0x3AD4` + `0xBE4 bl 0x3B64`: initializes NAND pins/controller and probes NAND ID; if `0x3B64() == 0`, `0xBFC bl 0x53EC` tries up to `0x22 + 0x14 = 54` NAND geometry presets via `0x392C` + `0x516C -> 0x5040` (returning `1` with `"Retry Fail\n"` if all fail).
   - `0xC28 bl 0x5040(0x3F000000, 0)`: reads **primary reserved header (copy 0)** — calls `0x4D78` for first valid block, reads `0x20` sectors (`0x4000` B), verifies magic `[+8] == 0xBEEF` (`0x50D4`) and 16-bit checksum `[+0x40] == sum16` with low byte `0x32` (`0x50F4..0x5108`), and clears bit 0 of `[0x10004054]` (`0x5148 bl 0x25E0`).
   - **Backup header retry (`0xC5C..0xC6C`):** if copy 0 fails, `0xBA4` retries **`0xC64 bl 0x5040(0x3F000000, 1)`** (copy 1), which advances by one block (`blkSize >> 9` sectors at `0x5098`), re-scans via `0x4D78`, validates `0xBEEF`/`+0x40`/`0x32`, and sets bit 0 of `[0x10004054]`.
   - **DRAM init & mapping (`0xC48 bl 0x1B68(0x3F000200, ...)`):** parses and executes the `DRAMPAR3` register-init script from the loaded header. At its tail (`0x21D8..0x21EC`), `0x1B68` sets `[0x3F00C4D0]=1`, queries DRAM size via `0x1B50` (`([0x10015872]&0x1F)<<26`), and calls **`0x65C(dram_mb)`**, which populates `L1[0x400 .. 0x400+dram_mb)` with 1 MiB DRAM sections (`0x40015406`..), flushes `[0x3F005000, 0x3F006000)`, and switches **`TTBCR` from `0x22` to `0x21`** (`0x6D4/0x6D8`) so `[0x40000000, 0x80000000)` becomes accessible.
   - **FW1 load (`0xD0C bl 0x5208(0x3F000000, 0x40000000, 0)`):** reads block 0 (`blkSize >> 9 = 0x200` sectors = `0x40000` B) via `0x4E34`, checks sum16 against `[hdr+0x42]` (`0x52BC..0x52D0`; sentinel `0x88888888` also passes), calls `blx (dst + 0x200)` (`0x533C/0x5340`), and if `+0x200` returns (as UPD does, unlike APP), reads the remaining sectors and checks sum16 against `[hdr+0x44]` (`0x5368..0x537C`).

### 3.2 Window A — Disturbance During PA-0 Header Read (`0x5040`) Before `0x1B68`

- **Convergence to `SPBoot>` (`CONFIRMED`, `SQ1-04..SQ1-06`, `SQ1-09`):** Both copy 0 (`0xC28`) and backup copy 1 (`0xC64`) must fail (or `0x53EC` must fail all 54 presets at `0xC0C`); `0xBA4` then returns `1` at `0xC70` -> `0x132C bne 0x1340` -> `0xAF00` / optional `0xAF1C` -> `0xF28 bl 0x31D8` (`SPBoot>`).
- **Critical DRAM / MMU state (`CONFIRMED`, `SQ1-02`, `SQ1-07`):** Because `0x1B68` never executed:
  1. The DRAM controller was never initialized by `DRAMPAR3` (`[0x3F00C4D0]` remains `0`).
  2. `L1[0x400..]` is zero **and** `TTBCR = 0x22` (`N=2, PD1=1`).
  3. Consequently, **`SPBoot>` CANNOT read or write `0x40000000`** in Window A — any `r`/`w`/`uartld 0x40000000` immediately triggers a Data Abort (`0x380 -> 0x1994 -> 0x1A94 -> 0x31A0 DEAD>`).
  4. **Recovery prerequisite (`CONFIRMED` mechanism, `PROVISIONAL` live):** To enable DRAM from Window A `SPBoot>`, one must first upload a valid `DRAMPAR3` blob into mapped **SRAM** (e.g. `uartld 0x3f000200`) and run **`rampara 0x3f000200`** (`0xBA64 -> 0xBA88 b 0x1B68(addr, 0)`), which runs the DRAM controller init AND calls `0x65C` to map `0x40000000+` (`TTBCR := 0x21`). (One would also need to populate the reserved header fields `[0x3F00000C]/[0x3F00001C]/[0x3F000044]` and driver ctx `[0x3F00C530]` in SRAM before `j 0x40000200`.)

### 3.3 Window B — Disturbance During PA-0 FW/UPD Load (`0x5208`) After `0x1B68`

- **Convergence to `SPBoot>` (`CONFIRMED`, `SQ1-08`, `SQ1-09`):** Any failure of `0x5208(..., 0)` (zero size/start, `+0x42` checksum1 mismatch, or `+0x44` checksum2 mismatch) returns `1` to `0xD10`. At `0xD1C..0xD30`:
  - `0xD1C bl 0x25D0; 0xD20 tst r0, #0x100; 0xD24 beq 0xC70` checks `[0x10004054]` bit 8 (set on owner unit `0x0100`).
  - `0xD28 ldr r3, [r5, #0x20]; 0xD2C cmp r3, #0; 0xD30 bne 0xC70` — **inverted branch bug** (SPI `0x1074`, eSD `0x11D4`, eMMC `0x12FC` all use `beq 0x1340`). If `[hdr+0x20] != 0`, `bne` skips FW2 and returns `1`; if `[hdr+0x20] == 0`, it calls `0x5208(..., 1)` which immediately prints `"FW2 size fail\n"` and returns `1`.
  - Thus **every** `0x5208(..., 0)` failure converges to `0x132C -> 0x1340 -> 0xF28 -> 0x31D8` (`SPBoot>`).
- **Exact Window B state at `SPBoot>` (`CONFIRMED`):**
  - **DRAM:** Initialized (`0x1B68` passed) and mapped (`L1[0x400..]`, `TTBCR=0x21`).
  - **SRAM:** `[0x3F000000, 0x3F004000)` reserved header (including `DRAMPAR3` at `+0x200`) and `[0x3F00C514, 0x3F00C57C)` NAND driver context are populated.
  - **MMU / L1 / VBAR / IRQs:** MMU/caches are **ON** (`SCTLR=0x20C5187D`, `L1[0]=0x3F006001` mapping PA-0, `L1[0x3F0]=0x3F006401` mapping SRAM, `L1[0x400..]` mapping DRAM). PA-0 never wrote `VBAR` (`0` MCR writes -> reset default `0`, PA-0 vectors `0x18 -> 0x394 -> 0x1540` with null handler table `0x3F00C16C`). Although `0x1524` executed `cpsie if`, `0x47C/0x480` masked all peripheral IRQs (`[0x10000818]=0xFFFFFFFF`, `[0x1000081C]=0xFF`).
- **Complete Decode of Watchdog `0xAF00` / `0xAF1C` / `0x2CEC` (`CONFIRMED` register writes & arithmetic, `SQ1-09..SQ1-11`; `PROVISIONAL` silicon reset wiring):**
  - `0x1340`: `bl 0xAF00; cmp r0, #0; beq 0xF28; bl 0xAF1C; b 0xF28 -> bl 0x31D8`.
  - `0xAF00`: calls `0xAED8 -> 0xAC4C(0x53)` to read RTC register `0x53` byte; returns `1` if `(byte & 0x0F) != 0`, else `0`.
  - `0xAF1C`: reads `RTC[0x53]`; splits `r4 = byte >> 4` (timeout in seconds, `0..15`) and `r3 = byte & 0x0F` (arm/retry counter); decrements `r3` (`subhi r3, r3, #1` if `r3 > 1`, else `0`); writes back `(r4 << 4) | r3` via `0xAEC0 -> 0xAB64(0x53)`; computes `r1 = 0x3E8 * r4 = 1000 * r4` and calls **`0x2CEC(r0=3, r1=1000*r4)`**.
  - `0x2CEC(3, r1)` writes channel 3 (`base = 0x10000000 + (3<<4) + 0xA00 = 0x10000A30`):
    1. `[0x10000A30]` (byte) := `0` (stop ch3).
    2. `[0x10000A32]` (halfword) := `0x6977` = `26,999` = `(27,000,000 / 1,000) - 1` (**1 kHz / 1 ms tick prescaler**, proven by APP timer API `0x4002A200..0x4002A22C` using `0x019BFCC0 = 27 MHz` and `0x3B9ACA00 = 1e9 ns`).
    3. `[0x10000A34]` (word) := `1000 * r4` (reload count = `r4` seconds, `0..15 s`).
    4. `[0x10000A30]` (byte) := `5` (`bit 0 = enable`, `bit 2 = 0x04` mode bit; peripheral IRQ remains masked -> consistent with HW watchdog reset, `PROVISIONAL` on silicon).
  - **Disarming from `SPBoot>` (`CONFIRMED` in bytes):** **`w b 0x10000a30 0`** writes the exact stop byte (`0`) used by PA-0 reset (`0x2DC`), PA-0 `0x2CEC` (`0x2D00`), UPD `0x400690E8`, and APP's own watchdog-pause routine (`0x401EF12C`). Because UPD never ran `0x4007A840`, in Window B (and Window A) `w b 0x10000a30 0` must be sent immediately upon seeing `SPBoot>` if `RTC[0x53]` could be non-zero.
- **Recovering Stock APP from Window B's `SPBoot>` (`CONFIRMED` static path, `PROVISIONAL` live):**
  - Entry trampoline `0x40000200` -> Entry Verifier `0x40000338` -> accept tail `0x400005E8..0x4000078C` -> APP reset `0x40000EC0` is **self-contained with respect to MMU/VBAR/GIC**:
    - `0x40000200..0x4000022C` writes `[0x10005104]=0x30`, `[0x10000020/21]=0x1F`, `[0x10001300]=0x12345678`.
    - Accept tail calls PA-0 `0xB34` and PA-0 `0x788` (both mapped under PA-0's `L1[0]=0x3F006001`!), disables/flushes caches + invalidates TLB in `0x788`, and jumps to `0x40000000 -> 0x40000EC0`.
    - APP reset `0x40000EC0` sets all mode SPs, builds APP's own MMU (`0x40001180`), writes `VBAR = 0x40000000` (`0x40000F34`), initializes GIC (`0x40000F7C`), and launches ThreadX + `thrMboot`.
  - **Required SRAM check before `j 0x40000200` (`CONFIRMED`):** Entry verifier gate `0x4000081C..0x40000868` reads `[0x10004054] & 2`: if `0` (normal Window B state, since `0x5208` did not set bit 1), it uses `[0x3F00001C]` (`fw1Size`); if `1`, it uses `[0x3F000020]` (`fw2Size`). If PA-0 had been loading APP from FW1 (`+0x1C == 0xE38400`, matching this unit's captured header), the T-512 5-patch recipe (`V3` + Stage-29 sum + `[0x3F00000C]=0x01000000` + `[0x3F00C530]=0x01000000` + `[0x3F000044]=0x0000`) works directly after `w b 0x10000a30 0` + chunked `uartld` + `cachef`. (If `[0x3F00001C]` instead held a smaller UPD size on a two-stage header, one would also set `w l 0x3f00001c 0x00e38400` so `AD+4` covers `0x71C2` sectors.)

### 3.4 Window C — Disturbance After UPD Boots, During UPD's NAND Read of APP (`CONFIRMED`, `SQ1-12`, `SQ1-13`)

- UPD startup task `0x4000125C` calls `0x400009C4` (which registers `0x40000888` as the rawC/storage-ready callback at `0x40000C68..0x40000C6C -> 0x4000E558 -> 0x4001C76C` `[0x400A3A6C+0xC]`), then tail-calls `0x400007F4`:
  - `0x40000814 bl 0x40009CA0`: spawns UPD `"Cmd"` UART0 monitor thread (`0x40009C48`, banner `"* Press 'Enter' to continue *"`, `cmd>` prompt).
  - `0x4000081C bl 0x40010C70(0)`, `0x40000820 bl 0x4000F1AC -> b 0x40012100`, `0x40000824 bl 0x4000F028 -> b 0x4001111C`: initializes USB target / ISP endpoints and `USBCONTROL` tasks.
  - `0x4000082C bl 0x40074CB4(1)`, then returns cleanly into ThreadX.
- When storage mounts, the mount task reads `[0x400A3A6C+0xC]` via `0x4001C77C` (`0x4001BA60` / `0x4001BE40` / `0x4001D7A8`) and invokes `0x40000888`, which tries `:RAWCBOOT0..5` and falls through to `0x40000994..0x400009A0 b 0x4000F270(":DEF_FW2", 0x40000000)`.
- **On NAND read or checksum failure inside `0x4000F270` (`CONFIRMED`, `SQ1-13`):**
  - Read error (`op-5` `0x4002C88C` returns non-zero): `0x4000FB14..0x4000FB20` prints `"%s read error\n"` and returns `fp != 0` (`0x4000FBDC`).
  - Checksum error (for `:DEF_FW1` / `:DEF_FW2` where `r4 >= 0`): `0x4000FAE0..0x4000FB08` computes 16-bit full-image byte sum via `0x4006B108`, compares against `op-4(0xE/0xF)` = **`([hdr+0x42] + [hdr+0x44]) & 0xFFFF`** (FW1) or **`([hdr+0x46] + [hdr+0x48]) & 0xFFFF`** (FW2) (`0x4002DFF4..0x4002E010`), prints `"FW%d checksum error, expect %xh, real %xh\n"`, and returns `1` (`0x4000FBD8`). (For `:MB_FW1`/`:MB_FW2`, `r4 < 0` skips `0x4006B108` at `0x4000FAD0`.)
- **Outcome:** UPD has **zero references to `0x31D8`** (`SQ1-12`) and does **not** enter `SPBoot>`, does **not** retry, and does **not** hang. Instead, `0x40000888` simply returns `1` to the mount task (which continues mounting Disk A/B), leaving UPD alive in ThreadX with its UART0 `cmd>` console and USB ISP running (and no APP overwrite ever happens to terminate them).

---

## 4. Side Question 2 — Interrupted Flash (On-Camera Updater Erase, Write & Commit Order)

### 4.1 Stock `2.00` `FPUPDATE.DAT` Payload Map & Complete Top-Level Update Order (`CONFIRMED`, `SQ2-01..SQ2-05`)

From stock `FPUPDATE.DAT` (`3c1c6629…`, `165,795,434` B = `0x09E1D66A`; signed container payload `[0, 0x09E1D16A)` + `0x500` B RSA footer) parsed by `0x405F8FDC`:

| Container Range `[start, end)` | Size | Component | Written by On-Camera Updater? |
|---|---:|---|---|
| `[0x00000000, 0x00000200)` | 512 B | `SUNP BURN FILE` HDR0 | Metadata only (container sum `0x1FC` verified) |
| `[0x00000200, 0x000A2C00)` | 666,112 B (`0xA2A00`) | First-stage **UPD** | **NO — NEVER READ OR WRITTEN** (`CardUpdate` has 0 loads of `[r4,#0x14]`, `SQ2-05`) |
| `[0x000A2C00, 0x000A3C00)` | 4 KiB | `SUNP BURN HDR 1` | Parsed (`storageType=5` Nand, `verify=1`, `autoPowerOff=0`, `updateFw2=0`, `rsvA/B/C=120M/10M/64M`) |
| `[0x000A3C00, 0x000A3D20)` | 288 B | `SUNP BURN HDR 2` | Parsed (2 XOR-`0x7A` entries: Disk A, Disk B) |
| `[0x000A3D20, 0x078A3D20)` | 120 MiB (`0x7800000`) | **Disk A** (`A:\RO_RES` FAT image) | **YES — Step 7a** (after FW1) |
| `[0x078A3D20, 0x082A3D20)` | 10 MiB (`0xA00000`) | **Disk B** (`B:\USER_RES` FAT image) | **YES — Step 7b** (after Disk A) |
| `[0x082A3D20, 0x08FE3D20)` | 13.25 MiB (`0xD40000`) | **`rawC`** (`firstburn` Linux kernel + rootfs) | **YES — Step 8** (after Disk B) |
| `[0x08FE3D20, 0x09E1C120)` | 14.22 MiB (`0xE38400`) | **FW1 = Main APP** | **YES — Step 5** (`0x405F03D4 -> 0x405EF18C(r0=0)`) |
| `[0x09E1C120, 0x09E1CA70)` | 2,384 B | `SUNP BURN HDR 3` (21 backup paths) | Backed up to `H:/IBACKUP` (Step 2) & restored (Step 10a) |
| `[0x09E1CA70, 0x09E1D16A)` | 1,786 B (`0x6FA`) | **`DRAMPAR3`** | **CONDITIONAL — Step 9** (`op-7`, skipped on `2.00->2.00`: `"Dram Para : Same !!"`) |
| *(none — `fw2Off = 0`)* | 0 B | **FW2** | **NO — SKIPPED** (`updateFw2=0`, prints `"keep original Firmware2."`) |

**Exact execution order from confirm OK (`0x404990E0 bl 0x40485D00`, `CONFIRMED`, `SQ2-03`, `SQ2-04`):**
- **Pre-engine (`Setup_FwUpgradeProcess` `0x40485D00..0x40485E70`):**
  1. `0x40485E00..0x40485E08`: `0x400BBF50(0x14, 6)` -> `0x405F94D0(6)` sets backup drive to **`H:` (drive `6` = volatile RAMDisk)**.
  2. `0x40485E0C..0x40485E14`: `0x400BBF50(0x13, 0)` -> `0x405EFD9C(0)` clears `[0x413E4684+8]` bit 0.
  3. **`0x40485E18..0x40485E20`: `0x400BBF50(0x15, 1)` -> `0x405EFDBC(1)` SETS `[0x413E4684+8]` bit 1 = 1 (`damage FW1 checksum1` guard ON).**
  4. `0x40485E70 bl 0x405ADE18 -> b 0x405F9B04 -> bl 0x405F9794 -> bl 0x405F8FDC` (parse HDR0–3) -> `blx 0x405EFDDC` (`CardUpdate`).
- **Inside `CardUpdate` (`0x405EFDDC..0x405F19E0`, up to 3 attempts on verify error `0x17`/`0x18`):**
  - **Phase 1 (`0x405EFDF0..0x405EFFB0`):** Container checksum `[0, 0x09E1D16A)` == 0; verify storage type == `"Nand"`. *(Zero NAND writes.)*
  - **Phase 2 (`0x405F0034..0x405F0170`):** Copy 21 HDR3 files (`A:\RO_RES\COLD.BIN`, `DEFTPXL0/1.BIN`, `BPCAP.BIN`, `BPVIDEO0..4.BIN`, `VIDEOPIX0..4.BIN`, `IQ\LSCIQ.BIN`, `IQ\BOOTLSC.BIN`, `B:\USER_RES\UIBTGPS/UIBTRES/UIDATA/LOG_DSC0/LOG_FMT0.BIN`) to **`H:/IBACKUP`**. *(Zero NAND writes.)*
  - **Phase 3 (`0x405F0174..0x405F020C`) — `damage FW1 checksum1`:** Because `[0x413E4684+8] & 2 != 0` and attempt == 3, reads reserved header (`op-0xA`), saves old `+0x42` into `[0x413E4684+0xC]`, and calls **`op-3`** (`0x400C808C`) with **`+0x42 = old_checksum1 + 2`** (preserving `+0x1C` and `+0x44`), committing backup copy `phase^1` first and active copy `phase` second (`0x400C7394`).
  - **Phase 4 (`0x405F0210..0x405F0308`) — Partition check, header alloc & FAT format:** Calls **`op-0`** (`0x400C6838`, `nandRsvSizeChk`), **`op-1`** (`0x400C7930`, `nandRsvHeaderAlloc` — on equal partition sizes `2.00->2.00`, copies `nrFw1/+0x38`, `badFw1/+0x16C`, **damaged `+0x42`**, `+0x44`, `+0x1C` into the new header buffer at `0x400C7B88..0x400C7BAC` and rewrites both header copies `phase^1` then `phase`), then `0x405EEE9C`, then formats Disk A (`0x405EF038(0)`), Disk B (`0x405EF038(7)`), and Disk C (`0x405EF098()`).
  - **Phase 5 (`0x405F03B4..0x405F040C`) — `update Firmware1`:** Calls `0x405EF18C(r0=0, ...)` (§4.2).
  - **Phase 6 (`0x405F040C..0x405F0458`):** Checks `[r4+0x234] == 1` -> **skipped** (`0 != 1`, `"keep original Firmware2."`).
  - **Phase 7 (`0x405F0458..0x405F0F60`) — `update res files`:** Writes + readback-verifies Disk A (`0x7800000` B), then Disk B (`0xA00000` B).
  - **Phase 8 (`0x405F0F84..0x405F13E0`) — `update rawC`:** Calls `op-0xF(0x63)` then `[0x40021AF0](1)` to write + readback-verify `rawC` (`0xD40000` B Linux/`firstburn`).
  - **Phase 9 (`0x405F13E0..0x405F1608`) — `update Dram Parameter`:** Calls **`op-7`** (`0x400C7F14`), which `memcmp`s `[+0x200..)` against the new `DRAMPAR3`. On `2.00 -> 2.00`, prints `"Dram Para : Same !!"` and **skips writing flash** (`0x400C7FAC b 0x400C805C`). If changed, updates `[+0x200..)` (preserving damaged `+0x42`) and commits `phase^1` then `phase`.
  - **Phase 10a (`0x405F1674..0x405F17BC`):** Restores all 21 HDR3 files from `H:/IBACKUP` to `A:\RO_RES\*` / `B:\USER_RES\*`, then deletes `H:/IBACKUP`.
  - **Phase 10b (`0x405F17C0..0x405F1844`) — `restore FW1 checksum1`:** Reads current reserved header (`op-0xA`), loads true `new_checksum1` from `[0x413E4684+0xC]`, and calls **`op-3`** (`0x400C808C`) to restore `+0x42 = new_checksum1` in copy `phase^1` first, then copy `phase` second!
  - **Completion (`0x405F1864..0x405F1914`):** Prints `"***** Card ISP complete! *****\n"`; on exhausted-retry error instead prints `"keep damaged FW1 checksum\n"` (`0x405F18DC`).

### 4.2 Inside FW1 (`0x405EF18C`, `r0=0`) & Dual-Copy Header Commit (`0x400C808C -> 0x400C7394`) (`CONFIRMED`, `SQ2-06..SQ2-10`)

1. **No upfront full-image erase (`CONFIRMED`, `SQ2-06`, `SQ2-08`):** `0x405EF270..0x405EF290` calls **`op-2`** (`0x400C6DEC`, `nandFwAlloc`), which contains **zero** `blx` calls and performs **zero** NAND erases (on `2.00 -> 2.00`, `nrFw1 - badFw1 == needed_blocks`, so `op-2` is a complete no-op).
2. **Sequential bottom-to-top per-block erase-then-write (`CONFIRMED`, `SQ2-06`, `SQ2-08`):**
   - `0x405EF2A0` initializes `offset = [sp, #0xC] = 0`; each outer-loop iteration advances `offset += chunk_len` (`0x405EF52C`), accumulates `sl` (`checksum1` over `[0, 0x40000)`) and `[sp, #0x14]` (`checksum2` over `[0x40000, 0xE38400)`), calls **`op-6`** (`0x400C704C`, `nandFwWrite`), and immediately readback-verifies the chunk via **`op-5`** (`0x400C6F2C`, `nandFwRead`) + `memcmp` (`0x405EF49C`).
   - Inside `op-6` (`0x400C704C`): starting at physical block `startFw1 + offset/0x40000`, the loop (`0x400C7130..0x400C727C`) processes **one 256 KiB (`0x40000`) NAND block at a time, ascending from block 0 (`[0, 0x40000)`) through block 56 (`[0xE00000, 0xE38400)`)**:
     - Skip bad blocks (`0x400CC154`); read head/tail sectors if partial block (`[dev+0x2C]`); **erase single block (`[dev+0x34]` at `0x400C71BC`)**; **program single block (`[dev+0x30]` at `0x400C722C`)**; increment block index (`0x400C7254`).
   - There is **no** ping-pong/staging FW slot: FW1 is overwritten **in place** from block 0 upward.
3. **Post-FW1 `op-3` commit still keeps `+0x42` damaged (`CONFIRMED`, `SQ2-06`):**
   - After all 57 blocks finish, `0x405EF548..0x405EF580` tests `[0x413E4684+8] & 2` (set!), saves true `new_checksum1` (`sl`) into `[0x413E4684+0xC]`, adds `+2` (`sl = new_checksum1 + 2`), and calls `0x405EF5A8` **`op-3`** (`0x400C808C`) with `(size=0xE38400, index=0, checksum1=new_checksum1+2, checksum2=new_checksum2)`.
4. **Dual-copy reserved header commit (`0x400C808C -> 0x400C7394`, `CONFIRMED`, `SQ2-09`):**
   - Reads `[0x10004054] & 1` via `0x40057DCC` (`phase`, `0` on normal copy-0 boot).
   - **Call 1 (`0x400C815C..0x400C8168`):** calls `0x400C7394(buf, phase ^ 1)` -> scans bad blocks, recomputes `+0x40` (low byte `0x32`) & `+0x4A`, **erases & writes backup copy `phase ^ 1` FIRST** (`0x400C787C` erase, `0x400C78B4` write `0x20` sectors).
   - **Call 2 (`0x400C8180..0x400C8190`):** calls `0x400C7394(buf, phase)` -> skips bad-block rescan (`0x400C741C bne 0x400C7838`), **erases & writes active copy `phase` SECOND**.
   - Therefore, a power loss during **any** `op-3` / `op-1` / `op-7` header commit tears at most **one** copy; PA-0 `0x5040` automatically falls back to the intact copy (`0xC64`), keeping DRAM initialization (`0x1B68`) intact.
5. **Stage-9 9-of-57 Block Coverage & Tail Analysis (`CONFIRMED`, `SQ2-10`):**
   - Stock APP (`0xE38400` B) spans **57** 256 KiB blocks (`0..56`).
   - Stage 9 (`0x40000B94 = 0x8E05`) sums 5 ranges: `[0x020000, 0x0B9800)` (**blocks 0–2**), `[0x93DA00, 0x98B200)` (**blocks 36–38**), `[0xADA200, 0xAEE000)` (**block 43**), `[0xD5D600, 0xD66400)` (**block 53**), and the high tail `[0xE37A00, 0xE38400)` (**block 56**).
   - **48 blocks** (`3..35`, `39..42`, `44..52`, `54..55`) are **NOT** covered by Stage 9.
   - Because `op-6` writes bottom-to-top without upfront erase, an interruption in any of those 48 blocks leaves blocks `0..2` = NEW and blocks `36..38/43/53/56` (including the tail!) = **OLD (still intact, NOT erased!)**. For `2.00 -> 2.00` (or any Mod -> Stock revert whose Stage-9 bytes match stock), **100% of Stage 9 matches `0x8E05`!** Only the `+0x42` damage guard prevents boot from passing Stage 9 into a `thrMboot` `b .` hang (`0x4000F290`).

### 4.3 Complete Interruption-Window Classification Table

*(All claims graded `CONFIRMED` for static code/header state and `PROVISIONAL` for physical NAND tear behavior during an active erase/program cycle.)*

| # | Interruption Window (Phase & Exact Range) | On-Flash State Left Behind | Next Cold Boot — PA-0 Direct Model (`0xBA4 -> 0x5208`) | Next Cold Boot — UPD Model (`0x4000F270`) | Verdict & Special Hazards |
|---|---|---|---|---|---|
| **W1** | **Phases 1–2** (container sum `0x405EFDF0` or HDR3 backup to `H:/IBACKUP` `0x405F0034`) | **100% untouched** (old headers, old FW1, old Disk A/B, old rawC intact) | Normal cold boot into old APP | Normal cold boot into old APP | **CLEAN** (no damage, no recovery needed) |
| **W2a** | **Phase 3 (`damage FW1 checksum1`) — during copy 1 (`phase^1`) write** (`0x400C8168`) | Copy 0 intact (old valid `+0x42`); copy 1 torn; FW1/Disks/rawC untouched | PA-0 reads intact copy 0 -> normal boot into old APP | Normal boot into old APP | **CLEAN** (copy 0 unaffected) |
| **W2b** | **Phase 3 (`damage FW1 checksum1`) — during copy 0 (`phase`) write** (`0x400C8190`) | Copy 0 torn; copy 1 valid with **damaged `+0x42 = old+2`**; FW1/Disks/rawC untouched | PA-0 copy 0 fails -> falls back to copy 1 (`0xC64`) -> `0x5208` fails `+0x42` (`old != old+2`) -> **`SPBoot>`** (Window B state) | `:DEF_FW1` fails `sum16` -> UPD stays alive (`cmd>` + USB ISP); `:MB_FW1` skips `+0x42` -> boots old APP | **PROMPT-REACHABLE (`SPBoot>`)** under PA-0 (old APP intact on flash; repairable via `SPBoot>`) |
| **W3** | **Phase 4 (`op-0` / `op-1` / Disk A, B, C format)** (`0x405F0270..0x405F0308`) | Both header copies valid with **damaged `+0x42 = old+2`** (at least 1 copy valid during `op-1` tear); old FW1 intact; **Disk A/B/C formatted!** | PA-0 fails `+0x42` -> **`SPBoot>`** (Window B state) | `:DEF_FW1` fails `sum16` -> UPD `cmd>` + USB ISP; `:MB_FW1` boots old APP onto empty Disk A/B | **PROMPT-REACHABLE (`SPBoot>`)**, **CRITICAL HAZARD: volatile `H:/IBACKUP` lost -> factory calibration on Disk A/B wiped!** |
| **W4** | **Phase 5a — FW1 block 0 `[0, 0x40000)` erase/write** (`op-6`, block 0) | Both headers valid (`+0x42 = old+2`); **block 0 erased (`0xFF`) or torn**; blocks 1..56 old; Disk A/B formatted | PA-0 `0x5208` reads torn block 0 -> fails `+0x42` (~1/65536 collision chance) -> **`SPBoot>`** (Window B state; even on 1/65536 collision, torn block 0 fails Stage 9 -> `SPBoot>`) | `:DEF_FW1` fails `sum16` -> UPD `cmd>` + USB ISP; `:MB_FW1` jumps into torn block 0 -> **CRASH/UNDEFINED** (if trampoline/verifier torn) or Stage-9 -> `SPBoot>` | **PROMPT-REACHABLE (`SPBoot>`)** under PA-0; **UNSAFE/CRASH RISK** under `:MB_FW1`; **calibration lost** |
| **W5a** | **Phase 5b — FW1 blocks 1..56, inside the 8 upper Stage-9 blocks `{1,2,36,37,38,43,53,56}`** (`op-6`) | Both headers valid (`+0x42 = old+2`); block 0 = NEW; block `k` torn; blocks `> k` = OLD; Disk A/B formatted | PA-0 fails `+0x42` (`new_c1 != old_c1 + 2`, guaranteed for `2.00->2.00` `0x3828 != 0x382A`) -> **`SPBoot>`**. Even if `+0x42` collided, Stage 9 catches torn block `k` -> **`SPBoot>`** | `:DEF_FW1` fails `sum16` -> UPD `cmd>` + USB ISP; `:MB_FW1` catches torn block `k` in Stage 9 -> **`SPBoot>`** | **PROMPT-REACHABLE (`SPBoot>`)** under PA-0 and `:MB_FW1`; **calibration lost** |
| **W5b** | **Phase 5b — FW1 blocks 1..56, inside the 48 NON-Stage-9 blocks (`3..35, 39..42, 44..52, 54..55`)** (`op-6`) | Both headers valid (`+0x42 = old+2`); blocks `0..k-1` = NEW; **block `k` torn**; blocks `k+1..56` (incl. Stage-9 tail!) = OLD; Disk A/B formatted | **PA-0 direct with guard ON:** fails `+0x42` (`new_c1 != old_c1 + 2`) -> **`SPBoot>`** (Window B state). *(Rare collision if `new_c1 == old_c1 + 2` -> Stage 9 PASSES -> **`thrMboot` `0x4000F290` `b .` HANG!**)* | `:DEF_FW1` fails `sum16` -> UPD `cmd>` + USB ISP. **`:MB_FW1` (skips `+0x42`) or guard OFF (`bit1=0`):** Stage 9 PASSES (old tail intact!) -> **`thrMboot` `0x4000F290` `b .` HANG (UNRECOVERABLE via software)!** | **PROMPT-REACHABLE (`SPBoot>`)** under stock PA-0 guard (for `2.00->2.00`); **HARD `thrMboot` HANG** if `+0x42` is bypassed/collides; **calibration lost** |
| **W6** | **Phase 5c — post-FW1 `op-3` commit** (`0x405EF5A8`, writing `new_c1+2`, `new_c2`) | All 57 FW1 blocks = NEW; copy `phase^1` written first, then `phase`; **at least one copy valid with damaged `+0x42`** (`old+2` or `new+2`) | PA-0 reads intact copy -> fails `+0x42` -> **`SPBoot>`** (Window B state) | `:DEF_FW1` fails `sum16` -> UPD `cmd>` + USB ISP; `:MB_FW1` boots NEW APP onto empty Disk A/B | **PROMPT-REACHABLE (`SPBoot>`)** under PA-0; **calibration lost** |
| **W7** | **Phases 7–10a — Disk A, Disk B, `rawC`, `op-7` DRAMPAR3, HDR3 restore** (`0x405F0458..0x405F17BC`) | All 57 FW1 blocks = NEW; both headers valid with **damaged `+0x42 = new_c1 + 2`** (at least 1 copy intact if `op-7` writes); Disk A/B/`rawC`/HDR3 partially written | PA-0 fails `+0x42` (`new_c1 != new_c1 + 2`) -> **`SPBoot>`** (Window B state) | `:DEF_FW1` fails `sum16` -> UPD `cmd>` + USB ISP; `:MB_FW1` boots NEW APP with partial Disk A/B/Linux | **PROMPT-REACHABLE (`SPBoot>`)** under PA-0; **calibration lost until Phase 10a completes** |
| **W8a** | **Phase 10b (`restore FW1 checksum1`) — during copy 1 (`phase^1`) write** (`0x405F1838 -> 0x400C8168`) | FW1, Disk A/B, rawC, DRAMPAR3, HDR3 **100% complete**; copy 0 valid with damaged `+0x42 = new_c1 + 2`; copy 1 torn | PA-0 reads intact copy 0 -> fails `+0x42` -> **`SPBoot>`** (Window B state; new FW1 + calibration are 100% intact on flash!) | `:DEF_FW1` fails `sum16` -> UPD `cmd>` + USB ISP; `:MB_FW1` boots NEW APP cleanly | **PROMPT-REACHABLE (`SPBoot>`)** under PA-0 (**zero data/calibration loss** — everything on flash is complete, only `+0x42` is still `+2`) |
| **W8b** | **Phase 10b (`restore FW1 checksum1`) — during copy 0 (`phase`) write** (`0x405F1838 -> 0x400C8190`) | Everything 100% complete; copy 0 torn; **copy 1 valid with RESTORED `+0x42 = new_c1`** | PA-0 copy 0 fails -> falls back to copy 1 (`0xC64`) -> `+0x42` matches -> **boots NEW APP cleanly!** | Boots NEW APP cleanly (from copy 1) | **CLEAN** (dual-copy fallback completes the update seamlessly; copy 0 self-heals on next update) |

---

## 5. Summary of Controls & Self-Check

- **Deterministic script:** `scripts/disassembly/t514_side_questions_check.py` — **29 PASS, 0 FAIL**, exit `0`, two consecutive runs byte-identical.
- **Controls verified (`CTRL-POS`, `MUT-01..MUT-05`):**
  - Positive controls locate APP `0x400007F0 = 0x31D8` and the sole direct caller of `0x405EFDBC` (`0x400BC3F0`).
  - Five in-memory byte and address/base mutants (`PA-0 0xD30 BNE->BEQ`, `PA-0 0x5F4 TTBCR #0x22->#0x21`, `APP 0x40485E1C val #1->#0` & `0x40485E18 sel #0x15->#0x13`, `APP pool 0x405EF610 0x413E4684->0x413E4694`, `APP op-3 0x400C815C eor->mov`) all fail their respective checks as required.
- **Boundaries honored:** `firmware/original/` and `firmware/extracted/` opened read-only; no builds, no Linear writes, no T-510 pinned files modified, no bench/fault-injection procedures written.
