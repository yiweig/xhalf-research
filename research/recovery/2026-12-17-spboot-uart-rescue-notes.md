# Sitting-2 Post-Install No-Boot Root Cause & `SPBoot>` UART Rescue Notes

**Date:** 2026-12-17 (updated 2026-12-21 with multiboot stage gates `0x40000BA0`/`0x40000BA4`, T-465/T-466 reconciliation, and single-session bench usability)  
**Status:** Offline static analysis of pinned bytes; hardware rescue **NOT** yet executed (**HOLD stands** — awaiting hardware arrival and owner go).  
**Scope:** Exact root-cause proof for the Sitting-2 (`1ae11809…`) post-install no-boot, verified `SPBoot>` BootROM UART protocol/command syntax, 3-word volatile RAM rescue sequence, and bench safety checklist.

---

## 1. Verified Inputs & Provenance

| Artifact | Path | Size (B) | SHA-256 |
|---|---|---:|---|
| BootROM PA-0 page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Stock 2.00 APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Signed C1 mod container | `build/images/t461-c1-lever-fix-signed.dat` | 165,795,434 | `1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f` |
| Genuine stock 2.00 revert | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

All byte ranges are end-exclusive `[start, end)`. APP VA convention: `VA = 0x40000000 + APP_offset`.

---

## 2. Root Cause of the Sitting-2 No-Boot (Byte-Verified)

### 2.1 Entry verifier gate (`0x40000338` — stage 9, `[0x40000B94]`)
1. The APP `+0x200` entry trampoline (`0x40000200..0x4000022C`) writes `0x12345678` to `0x10001300` and branches to the APP boot verifier at **`0x40000338`**.
2. `0x40000338` walks the 6-stage descriptor table rooted at **`0x40000B00`** (`[0x40000B00] = 6`, stage bitmask `[0x40000B04] = 0x98400500` → stages `9, 11, 23, 28, 29, 32`) and accumulates `r7` across **6 exact APP byte ranges** — summing `[0x20000, 0x40000)` in RAM and the rest via BootROM **`0x4E34`** (`0x4FF4..0x5000` 16-bit byte sum):
   - Range 1 (`r4=4, sl=8`): `[0x020000, 0x0B9800)`
   - Range 2 (`r4=5, sl=9` hi): `[0xADA200, 0xAEE000)`
   - Range 3 (`r4=5, sl=9` lo): `[0x93DA00, 0x98B200)`
   - Range 4 (`r4=6, sl=10`): `[0xD5D600, 0xD66400)`
   - Range 5 (`r4=2, sl=3`): `[0xE37A00, 0xE37C00)`
   - **Range 6 (`r4=0, sl=3`, `end_sec = 0x71C2`):** **`[0xE37C00, 0xE38400)`** — the full `0x800` tail, **including the 212 B C1 cave `[0xE38274, 0xE38348)`**.
3. At `0x40000574..0x4000059C`, `0x40000338` first checks the `0x88888888` poison constant (`0x40000578`), then compares `uxth(r7)` (`0x40000598`) against **`[0x40000B94] = 0x8E05`**:
   - Stock sums to `0x06658E05` → `uxth(r7) = 0x8E05` (match).
   - Signed C1 (`1ae11809…`) sums to `0x0665DA0E` → `uxth(r7) = 0xDA0E != 0x8E05` (170 diff bytes in cave).
4. On mismatch, `0x400005A0..0x4000078C` prints `cksum: da0e != 8e05\n`, `can't recovery\n`, and `(1)ASSERT:load failed\n` (`r3 = 3` table index, `r1 = r6 = 1` vararg; `T-463` §3.2), then calls BootROM **`blx 0x31D8`** (`Entering SP-Boot\n` → interactive UART0 `SPBoot>` loop before LCD/LED/lens/USB init).

### 2.2 Post-handoff multiboot stage gates (`thrMboot` `0x4000F064` — stages 11..32, `[0x40000B98..0x40000BA8]`)
The earlier "no second checksum gate" statement holds **only up to the `blx 0x40000000` handoff at `0x4000078C`**. Once APP main starts, **five additional multiboot stage checksum gates + one final whole-APP gate run**:
- `sysAppInit` calls `0x4000F39C` (`BL @ 0x4000354C`), spawning thread `thrMboot` (`0x4000F064`), and waits on stages `0x18` (`0x400036E8`), `0x1D` (`0x40003720`), and `0x20` (`0x4000373C`).
- `thrMboot` walks the same table at `0x40000B00`, loading each stage's three sector ranges (plus hole `[0x4C59, 0x56D1)` during stage 11 at `0x4000F148..0x4000F160`) through hook `+8` (`0x40029E04`, installed by `0x40000918` on the accept path) and validating against expected words `[0x40000B98..0x40000BA8]` via hook `+0xC` (`0x4002A174`).
- On mismatch, `0x4002A174` prints `chksum: %04x != %04x` and returns `1` → `0x4000F264` prints `stg%d chksum err` → **infinite hang at `0x4000F290` (`b .`)**.
- Although `V1`, `V2`, `V3`, and the C1 site (`0x20F76C`) lie outside the 6 entry ranges, **the C1 site fails stage 28 (`0x40000BA0`) and `V2`/`V3` fail stage 29 (`0x40000BA4`)**. (Even without the cave, `V2`/`V3` alone would fail stage 29.)

| Stage / Check | Expected word VA | Stock | Signed C1 (`1ae11809…`) | Differing bytes inside stage |
|---|---|---:|---:|---|
| Entry (stage 9) | `0x40000B94` | `0x8E05` | **`0xDA0E` FAIL** | C1 cave (`0xE38274..0xE38347`, 170 B) |
| Stage 11 | `0x40000B98` | `0xBDE6` | `0xBDE6` OK | none (includes hole `[0x4C59, 0x56D1)`) |
| Stage 23 | `0x40000B9C` | `0xCD8F` | `0xCD8F` OK | none |
| **Stage 28** | **`0x40000BA0`** | **`0xD350`** | **`0xD2E6` FAIL** | **C1 site (`0x20F76C..0x20F76E`, 3 B)** |
| **Stage 29** | **`0x40000BA4`** | **`0x9677`** | **`0x966B` FAIL** | **`V2 @ 0x486094`, `V3 @ 0x486228` (2 B)** |
| Stage 32 | `0x40000BA8` | `0xB757` | `0xB757` OK | none |
| Final check | NAND hdr `+0x44` (`[0x40000C80+0x44]`) | `0x3FA3` | **`0x8B36`** | whole APP `[0x40000, 0xE38400)` |

*(All 176 APP diff bytes accounted for: 170 + 3 + 2 = 175 inside the 6 stages + 1 byte `V1 @ 0x9A0` below `0x20000`. Address/base mutant `0x40000B04` and index mutants `idx=38`/`idx=36` all FAIL on stock as required by `AGENTS.md`.)*

### Why earlier gates missed it & why H13 does not apply
- `tests/t377_verifier_emulation.py` trapped at the first `blx 0x4E34` (`0x40000900`), only summing `[0x20000, 0x40000)`; `T-461` narrowed range 6 from `[0xE37C00, 0xE38400)` to `[0xE37C00, 0xE38274)`; `tests/t461-readiness.py:138` had the `0x38274` typo; and the earlier rescue walk stopped at `0x4000078C` before `thrMboot`.
- H13 (`D:\firmware.brn`) does not apply because NAND load succeeds and hands off to `0x40000200` (`checkpoint-3.md` S2), and `0x100040B4..B8 == 0` disables UPD's cold-boot button bypass.

---

## 3. Byte-Verified BootROM `SPBoot>` UART Specs

Verified independently by `T-465` (`619/619`) and `T-466` (`93/93`) against `pa0-page-composed-2026-12-05.bin`:

- **UART peripheral:** UART0 at MMIO `0x10000910..0x1000091C` (`0x2D38` init, `0x2D74` putc, `0x2DB4` getc). **No software gate, password, or mute flag anywhere in `0x31D8` / `0x2DF8` / `0xC500`.**
- **Baud rate & framing:** **`115200` baud** (`[0x1354] = 115200`, `[0x2D70] = 54,000,000` → divisor `468`, achieved `115,138.6` baud = −0.05%). `8N1` is not explicitly written by ROM (hardware default; confirmed on listen-only capture). Commands submit on **CR (`\r`, `0x0D`)**.
- **Prompt:** `SPBoot>` (`0xF740`).
- **Syntax traps (any one silently fails or dead-ends the rescue):**
  - **`0x` prefix is MANDATORY** on `r`, `w`, and `j` (`0xC9C0` `strtoul(..., base=0)`). Unprefixed `j 40000200` parses as decimal and crashes.
  - **Lowercase `l` is MANDATORY** (`0xDBC8` width table: `b=1, h=2, w=2, l=4`; case-sensitive — `w L ...` falls out of range and defaults to 1 byte/error). `w l` requires 4-byte aligned address (satisfied by `0xB94`/`0xBA0`/`0xBA4`).
  - **`r` `<size>` is in BYTES:** `r l 0x40000b94 4` reads exactly one 4-byte word (output format `ADDR: <word> <ascii>`).
  - **NEVER run `loadfw`:** `loadfw` (`0xBC04` → `0x5208`) calls `+0x200` internally and immediately re-fails `0xDA0E != 0x8E05`, resetting `[0x40000B94]` back to `0x8E05` (`T-465` correction).
  - **NEVER run `cpuinv` after `w`:** discards dirty cache lines. `cpuwb` is the safe explicit flush if ever needed; `cachef` is safe but unnecessary.

---

## 4. Verified 3-Word `SPBoot>` Rescue Sequence (Volatile RAM Patch → Menu Stock Revert)

### Static pre-rescue closure of state & survival
1. **No second gate before APP handoff (`0x4000078C`), and all post-handoff stage gates covered:** Patching all three mismatching table words (`0x40000B94`, `0x40000BA0`, `0x40000BA4`) satisfies both the entry verifier (`0x40000338`) and all five `thrMboot` stages (`11, 23, 28, 29, 32`). On the accept path after `0x40000598`, the only failure branch before `blx 0x40000000` is a NAND-read `-1` error (`0x40000700 -> 0x4000051C`).
2. **Patched words survive ROM `0x0788` + APP reset `0x40000EC0` → `thrMboot`:** All 3 words lie in `[0x40000B94, 0x40000BA8)` below every summed/copied range and disjoint from scratch `[0x40000AD0, 0x40000AE0)`. All **6** literal references to `[0x40000B00, 0x40000BC0)` across the 14.9 MB APP (`0x40000798`, `0x4000F374`, `0x4000F440`, `0x4000F4FC`, `0x4000F54C`, `0x40071DC8`) are strictly read-only, APP reset `0x40000EC0` never writes that range, and ROM `0x0788` executes `c7,c14,2` (clean & invalidate D-cache by set/way across L1/L2) right before `blx 0x40000000`, flushing all 3 patched words and the 4 hooks at `0x40000BC0` to DRAM.
3. **Final whole-APP check (`+0x44` = `0x8B36`):** Verified in the **APP** copy of the FW1 updater (`0x405EF200..0x405EF5A8`, which actually ran during Sitting 2): `[sp+0x1C]` = NAND block size (`0x40000`), bytes `< 0x40000` accumulate into `sl` (`checksum1`), bytes `>= 0x40000` accumulate into `[sp+0x14]` (`checksum2` = `0x8B36`), and `0x405EF5A0` stores both via op 3. At `SPBoot>`, `r h 0x3f000044 2` confirms live that `[0x3F000044]` holds `8b36` before `0x40000878` copies `[0x3F000000..0x3F000200)` → `[0x40000C80..0x40000E80)` for `0x4002A174`.
4. **Watchdog reconciled (`T-465` / `T-466`):** Reset clear (`0x2D0..0x30C`) is conditional on `[0x10000838] != 0` and clears 16 channels (`0x10000A00..0x10000AF0`); UPD startup (`0x4007A840`) also clears all 16 timer controls before APP load. The three `0xAF1C` armer call sites are `0xB90` (dead code), `0x134C` (ROM-load-failure path), and `0x1094` (post-UPD handoff). Net: **no software timeout at `SPBoot>`** — the battery is the time limit (reset-default residual settled by listen-only idle capture).

### Exact command card at `SPBoot>` (`115200 8N1`, CR line endings)

```text
r l 0x40000b94 4              # 1. expect 00008e05 (entry / stage 9)
r l 0x40000ba0 4              # 2. expect 0000d350 (stage 28 — C1 site)
r l 0x40000ba4 4              # 3. expect 00009677 (stage 29 — V2/V3)
r h 0x3f000044 2              # 4. expect 8b36 (live check: Sitting 2 updated NAND hdr +0x44)
w l 0x40000b94 0x0000da0e     # 5. RAM-only patch (lowercase 'l'!)
w l 0x40000ba0 0x0000d2e6     # 6. RAM-only patch
w l 0x40000ba4 0x0000966b     # 7. RAM-only patch
r l 0x40000b94 4              # 8. verify 0000da0e
r l 0x40000ba0 4              # 9. verify 0000d2e6
r l 0x40000ba4 4              # 10. verify 0000966b
j 0x40000200                  # 11. re-enter trampoline -> passes entry + all 6 stages -> boots UI
```

*(Bench diagnostic note: if only `0x40000B94` were patched, boot would pass `0x40000338` and then print `chksum: d2e6 != d350` → `stg28 chksum err` and hang at `0x4000F290`; a battery pull cleanly returns to `SPBoot>`.)*

### Stock restoration (MUST run in the same powered session after step 11 boots the UI)
1. **Standing `.brn` rule (`AGENTS.md`):** Before inserting any SD card, verify it holds **no `.brn`/`*.brn` or `firmware*` files** and holds genuine stock `firmware/original/2.00/FPUPDATE.DAT` (verify on-card SHA-256 = `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`).
2. Lift **all** probes and wires completely off the camera once the UI is up (do **not** power off — the 3-word RAM patch is volatile!).
3. Because the flashed C1 APP reports running `CurrVer = 2.00.00`, genuine stock `2.00.06` (`6 > 0`) passes the version gate directly — **no key-swap needed**.
4. Run the camera's standard firmware update menu (`2.00 -> 2.00`) with a full battery and hands off for ~5 minutes until `"firmware update completed"`.
5. Power off, power on normally: the camera boots byte-for-byte stock 2.00 on its own.

---

## 5. Bench Hardware & Safety Checklist (Before Opening the Camera)

### Equipment acquired
- **Disassembly:** iFixit Pro Tech Toolkit (JIS `J000`/`J00`, ESD tweezers, plastic spudgers, ESD wrist strap) + iFixit Magnetic Project Mat
- **Electrical ID:** Fluke 107 DMM + Probe Master `8017S` fine gold-plated needle leads
- **Hands-free probing (no soldering):** Sensepeek `PCBITE-7028` (A4 insulated magnetic baseplate, 4× magnetic PCB holders, 4× SP10 probes, Dupont & banana test wires)
- **UART / Logic Analyzer:** Bus Pirate 6 (1.65 V–5.0 V buffered I/O, built-in logic analyzer & UART bridge) + Bus Pirate 5/6 Probe Cable Set
- **Prototyping & lighting:** Global Specialties `EXP-300E` breadboard, Adafruit 1.0 kΩ 1/4 W axial resistors, 6" real-glass 2.25×/4× LED clamp magnifying lamp

### Strict bench safety order
1. **Battery OUT** for all disassembly, photos, ESD setup, and GND continuity mapping (Fluke 107 continuity mode from USB-C metal shield / SD shield / screw rings to candidate pads).
2. **Measure pad DC voltage FIRST** before connecting Bus Pirate 6: PA-0 sets no UART0 RX pull-up/down (`T-465`), so the bench owns the idle voltage (`~1.8 V` vs `~3.3 V`). Position SP10 needles with battery OUT, verify alignment under magnification + phone zoom, insert battery, flick power switch ON, read Fluke 107. Never feed 3.3 V into a 1.8 V pad.
3. **Never connect Bus Pirate `VOUT` to the camera:** cap `VOUT` with electrical tape; the camera powers itself from its own battery.
4. **Listen-only first (high-Z input + 1 kΩ series resistor):** confirm `cksum: da0e != 8e05`, `can't recovery`, `(1)ASSERT:load failed`, `Entering SP-Boot`, and `SPBoot>` print cleanly at `115200 8N1` (settling framing, watchdog idle, and IRQ residuals).
5. **Only after `SPBoot>` is confirmed:** verify candidate RX is not a stiff `VCC` rail (1 kΩ to GND test), connect Bus Pirate TX through a **1 kΩ series resistor**, confirm Enter (`\r`) echoes a fresh `SPBoot>`, and execute the 11-line command card in §4.

---

## 6. Single-Session Bench Usability (Battery, SD Card, LCD & Buttons While Wired)

Because the 3-word RAM patch is **volatile** (a power cycle resets `[0x40000B94/BA0/BA4]` back to stock and returns to `SPBoot>`), **the camera must stay powered from `j 0x40000200` straight through completing the stock `FPUPDATE.DAT` menu flash.** Plan the physical layout *before* powering on for Step 4–5:

1. **Leave `PCB SD CARD BD` plugged in:** It carries both the 3 battery spring contacts and the SD card slot (`p1-p11-f1.png`). Seat the **pre-verified stock `FPUPDATE.DAT` SD card** (`3c1c6629…`, zero `.brn` files) into the SD slot **before** the final `SPBoot>` boot (or leave the slot edge accessible so you can slide it in cleanly after UI boot without jolting the battery).
2. **Battery security (no bump-out mid-flash):** With the bottom/rear shell off, verify the fully charged `NP-W126S` battery stays firmly seated against the 3 spring contacts on `PCB SD CARD BD` (use a strip of low-tack painter's tape over the battery latch/base if the rear shell normally retains it — **never** risk the battery popping loose during the ~5-minute NAND flash!).
3. **Top plate (power switch + shutter/OK/menu controls) connected:** Keep the top-plate control flex connected so the power switch and controls work normally.
4. **Rear LCD + rear buttons connected for Step 5–6:** You need the rear LCD and rear directional/OK/MENU/DISP buttons to navigate `MENU → Firmware Update → 2.00 -> 2.00 → OK → OK`. Because the rear LCD assembly connects via one ~4 cm wide orange flex (`p1-p01-f1.png`), either:
   - swing the rear LCD shell gently open like a hinged door to one side (supported flat on a pad/book at chassis height with zero strain on the orange flex) during the final rescue boot, **or**
   - unplug the LCD only during the initial Fluke/pad-finding passes, then **power OFF, pull battery, re-seat the rear LCD ribbon cleanly**, and only then run the final 11-line `SPBoot>` boot so the UI comes up live on the LCD.
5. **Probe removal before flashing:** As soon as `j 0x40000200` prints `bk OK(...)` and the Fujifilm UI appears on the LCD, **carefully lift all SP10 probes and the GND clip straight up and move them completely away from the camera** before touching the menu or starting the 5-minute stock flash.
