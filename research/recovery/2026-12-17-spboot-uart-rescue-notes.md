# Sitting-2 Post-Install No-Boot Root Cause & `SPBoot>` UART Rescue Notes

**Date:** 2026-12-17  
**Status:** Offline static analysis of pinned bytes; hardware rescue **NOT** yet executed (awaiting hardware arrival and owner go).  
**Scope:** Exact root-cause proof for the Sitting-2 (`1ae11809…`) post-install no-boot, verified `SPBoot>` BootROM UART protocol/command syntax, and bench safety checklist.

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

1. The APP `+0x200` entry trampoline (`0x40000200..0x4000022C`) writes `0x12345678` to `0x10001300` and branches to the APP boot verifier at **`0x40000338`**.
2. `0x40000338` walks the 6-stage descriptor table rooted at **`0x40000B00`** (`[0x40000B00] = 6`) and accumulates a byte sum in `r7` across **6 exact APP byte ranges** — summing `[0x20000, 0x40000)` in RAM and the remaining sectors from NAND via BootROM **`0x4E34`** (called through `0x400008E8` → `blx ip @ 0x40000900`; BootROM `0x4FF4..0x5000` accumulates and returns each read's 16-bit byte sum):

   | Stage loop `(r4, sl)` | Sectors `[start, end)` | APP bytes `[start, end)` | Stock sum | Signed C1 (`1ae11809…`) sum |
   |---|---|---|---:|---:|
   | `r4=4, sl=8` | `[0x0007, 0x05CC)` (clamped `< 0x100`) | `[0x020000, 0x0B9800)` | `0x0428A8D3` | `0x0428A8D3` |
   | `r4=5, sl=9` (hi) | `[0x56D1, 0x5770)` | `[0xADA200, 0xAEE000)` | `0x005F7B4D` | `0x005F7B4D` |
   | `r4=5, sl=9` (lo) | `[0x49ED, 0x4C59)` | `[0x93DA00, 0x98B200)` | `0x01CB7A82` | `0x01CB7A82` |
   | `r4=6, sl=10` | `[0x6AEB, 0x6B32)` | `[0xD5D600, 0xD66400)` | `0x000EE7F9` | `0x000EE7F9` |
   | `r4=2, sl=3` | `[0x71BD, 0x71BE)` | `[0xE37A00, 0xE37C00)` | `0x0000511B` | `0x0000511B` |
   | **`r4=0, sl=3`** | **`[0x71BE, 0x71C2)`** (`end_sec=0x71C2` @ `0x400003E0`) | **`[0xE37C00, 0xE38400)`** | **`0x0002B64F`** | **`0x00030258`** |
   | **Total `r7` (`uxth`)** | | | **`0x06658E05` (`0x8E05`)** | **`0x0665DA0E` (`0xDA0E`)** |

3. At **`0x40000580..0x4000059C`**, the verifier compares `uxth(r7)` against the hardcoded expected 16-bit checksum at **`0x40000B94`** (`0x40000B00 + (6*5 + 7)*4`):
   - Stock `[0x40000B94] = 0x00008E05` → matches stock `0x8E05` (`beq 0x400005E8`).
   - In `1ae11809…`, the 212-byte C1 cave at **`[0xE38274, 0xE38348)`** lies inside range #6 (`[0xE37C00, 0xE38400)`), moving `uxth(r7)` to **`0xDA0E`**.
   - Every other edit (`V1`, `V2`, `V3`, `C1 site @ 0x20F76C`) lies outside the 6 summed ranges.
4. On mismatch (`0xDA0E != 0x8E05`), `0x400005A0..0x4000078C`:
   - prints `cksum: da0e != 8e05\n` via ROM `0x2700`,
   - calls `0x40000910` (returns `1` unconditionally),
   - prints `can't recovery\n` and `(3)ASSERT:load failed\n`,
   - calls **`blx 0x31D8`** (BootROM).
5. BootROM **`0x31D8`** prints **`Entering SP-Boot\n`** and enters an infinite interactive UART0 command loop (`0x2DF8` → `0x26EC` → `0x2DB4`), before any LCD, backlight, LED, lens motor, or USB controller is initialized.

### Why earlier gates missed it
- `tests/t377_verifier_emulation.py` trapped on the very first `blx 0x4E34` (`0x40000900`), so it only ever summed `[0x20000, 0x40000)` and never executed ranges #2–#6 or reached `cmp r1, r2 @ 0x40000598`.
- `T-461` narrowed T-396's `APP_VERIFIER_SUMMED` from `[0xE37C00, 0xE38400)` to `[0xE37C00, 0xE38274)` (confusing the `0x674`-byte bootstrap memcpy at `0x400005F4` with the 4-sector verifier sum `[0x71BE, 0x71C2)`).
- `tests/t461-readiness.py:138` had a typo (`0x38274` instead of `0xE38274`), misattributing the cave flip check.

### Why H13 (`D:\firmware.brn`) does not apply
- The first stage loads the flashed APP cleanly from NAND and hands off to `0x40000200` (overwriting itself at `0x40000000`), so the card fallback is never reached (`checkpoint-3.md` S2).
- On this unit, `0x100040B4..B8 == 0` (T-300), so UPD's cold-boot `"skip load FW"` button loop is skipped unconditionally (`beq 0x40000C68`).

---

## 3. Byte-Verified BootROM `SPBoot>` UART Specs

Verified directly from `firmware/extracted/pa0-page-composed-2026-12-05.bin`:

- **UART peripheral:** UART0 at MMIO `0x10000910..0x1000091C` (`0x2D38` init, `0x2D74` putc, `0x2DB4` getc).
- **Baud rate & framing:** **`115200` baud, 8N1** (`[0x1354] = 0x0001C200 = 115200`, called at `0x0DBC -> bl 0x2D38` with 54 MHz clock literal `[0x2D70] = 0x0337F980`).
- **Prompt:** `SPBoot>` (`0xF740`).
- **Command table (`0xD814..0xDA14`, 16-byte stride):**
  - `r` (`0xC978`) — `r [b|w|h|l] [<saddr> [<size>]]`
  - `w` (`0xC9B0` → `0xC5AC`) — `w [b|h|w|l] <startaddr> <val>`
  - `j` (`0xB97C`) — `j <addr>`
  - `cachef` (`0xB6D8`) — no args calls `0x870` (full cache flush); `cachef <addr> <size>` calls `0xB34`
  - `loadfw` (`0xBC04`) — reloads NAND header to `0x3F000000` and APP to `0x40000000`, returns to `SPBoot>`
  - `uartld` (`0xBCD4`) / `usbld` (`0xB0F4`) / `chksum` (`0xB2F4`) / `dump` (`0xC930`)
- **Width specifier table (`0xDBC8`, used by `w`):**
  - `b` = 1 byte (8-bit)
  - `h` = 2 bytes (16-bit)
  - `w` = 2 bytes (16-bit — **not** 32-bit)
  - **`l` = 4 bytes (32-bit)**
- **CRITICAL — `0x` prefix is MANDATORY for hex:**
  - Both `w` (`0xC658`, `0xC6EC`) and `j` (`0xB994`) call `0xC9C0` (`strtoul(s, &end, 0)` with **`base = 0`**).
  - Without `0x`, `j 40000338` parses as decimal `40000338 = 0x02625B52` and crashes. Always pass `0x`-prefixed hex.

---

## 4. Exact `SPBoot>` Rescue Sequence (Volatile RAM Patch → Menu Stock Revert)

When `0x40000338` fails and enters `SPBoot>`:
- `[0x3F000000]` (NAND reserved-block header) and `[0x40000000..0x40040000)` (including `0x40000B94`) remain intact in RAM.
- `0x40000B94` lies below the `0x40020000` sum start, so modifying it does **not** alter the computed `r7` sum (`0xDA0E`).

### Commands to type once `SPBoot>` is confirmed live on UART0 (`115200 8N1`)

```text
r l 0x40000b94 4              # 1. Read-only sanity check — MUST print 00008e05
w l 0x40000b94 0x0000da0e     # 2. Patch expected checksum in RAM only (volatile)
r l 0x40000b94 4              # 3. Verify write — MUST print 0000da0e
j 0x40000200                  # 4. Re-enter APP trampoline -> 0xDA0E == 0xDA0E -> boots UI
```

*(Optional fallback if `[0x3F000000]` were ever stale: run `loadfw` first, confirm `r l 0x40000b94 4` prints `00008e05`, then run steps 2–4. `cachef 0x40000b94 4` may also be run between steps 3 and 4 if needed.)*

### Pre-rescue static verification of `j 0x40000200`, watchdog, and UART0 (2026-12-18)

1. **Zero second checksum after `0x40000598`:** Once `0xDA0E == 0xDA0E` passes (`beq 0x400005E8`), the APP executes `0x40000878` (copies `0x200` B NAND header + `0x24` B ROM driver struct), `0x4000DF48` (`memcpy(0x40D5DE24, 0x3F000200, 0x3E00)` — config copy, no checksum), copies the `0x674`-byte bootstrap `[0x40E37C00, 0x40E38274)` to `0x3F000000`, zeroes BSS, prints `bk OK(%d)\n` (`0x40000A4E`), installs the 4 hooks at `0x40000BC0`, waits for UART0 TX empty, calls ROM `0x0788` (full cache disable + L1/L2 clean/invalidate + DSB/ISB), and executes `blx 0x40000000` directly.
2. **State preservation across failed boot → `SPBoot>` → `j 0x40000200`:** Before jumping to `0x31D8`, `0x40000338` writes only to `[0x40000AD0..0x40000AE0)` (re-initialized cleanly by `0x4000081C` on re-entry) and stack slots; `[0x3F000000..0x3F004000)`, `[0x3F00C514..]`, and `[0x40000000..0x40040000)` remain intact.
3. **Watchdog confirmed OFF at `SPBoot>`:** BootROM zeroes all 8 watchdog control regs (`0x10000A00..0x10000A70`) at reset (`0x02D0..0x02EC`). Its sole watchdog armer (`0xAF1C -> 0x2CEC`, channel 3 `0x10000A30`) is only called *after* `+0x200` returns (`0x1094`) or on a ROM-level load failure (`0x134C`). Because `0x40000338` jumps directly to `0x31D8` from inside `+0x200`, no BootROM watchdog is armed — giving unlimited calm typing time at `SPBoot>`.
4. **UART0 init & backup commands:** `0x2D38` sets UART0 divisor (`0x10000914`), enables UART0 (`0x10000910 = 1`), and sets bit 0 of `0x10000901` without explicitly toggling GPIO pull-ups (so `RX` may idle HIGH via default/external pull-up or float low near `0 V`). Backup commands verified in ROM: `loadfw` (`0xBC04`, reloads NAND header + APP and returns to `SPBoot>`), `uartld <0xaddr>` (`0xBCD4`, raw UART0 byte stream until idle timeout), and `usbld` (`0xB0F4`, enables USB PHY / Mask-ISP download).
5. **Exact UART0 assert text (`T-463` §3.2):** `(%d)ASSERT:load failed\n` passes `r1 = r6 = 1` (table index `r3 = 3`), so UART0 prints `(1)ASSERT:load failed` before `Entering SP-Boot`.

### Stock restoration after the UI boots
1. Prepare an SD card (no `.brn` or `firmware*` files) containing genuine stock `firmware/original/2.00/FPUPDATE.DAT` (verify on-card SHA-256 = `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`).
2. Because the flashed C1 APP reports running `CurrVer = 2.00.00`, genuine stock `2.00.06` (`6 > 0`) passes the version gate directly — **no key-swap needed**.
3. Run the camera's standard firmware update menu (`2.00 -> 2.00`) with a full battery and hands off until completion.
4. Power cycle; the camera returns byte-for-byte stock 2.00.

---

## 5. Bench Hardware & Safety Checklist (Before Opening the Camera)

### Equipment acquired
- **Disassembly:** iFixit Pro Tech Toolkit (JIS `J000`/`J00`, ESD tweezers, plastic spudgers) + iFixit Magnetic Project Mat
- **Electrical ID:** Fluke 107 DMM + Probe Master `8017S` fine gold-plated needle leads
- **Hands-free probing (no soldering):** Sensepeek `PCBITE-7028` (A4 insulated magnetic baseplate, 4× magnetic PCB holders, 4× SP10 probes, Dupont & banana test wires)
- **UART / Logic Analyzer:** Bus Pirate 6 (1.65 V–5.0 V buffered I/O, built-in logic analyzer & UART bridge) + Bus Pirate 5/6 Probe Cable Set
- **Prototyping & protection:** Global Specialties `EXP-300E` breadboard, Techni-Pro `758ST1643` low-static Kapton tape (1/4"), 1.0 kΩ 1/4 W axial resistors

### Strict bench safety order
1. **Battery OUT** for all disassembly, photos, Kapton masking, and GND continuity mapping (use Fluke 107 continuity mode from USB-C metal shield / screw boss to candidate pads — see `research/recovery/T-085-uart-hardware-evidence.md` for candidate pads C2/C3).
2. **Measure logic voltage FIRST** before attaching Bus Pirate 6: seat probes with battery OUT, verify alignment under magnification, insert battery, flick power switch ON, and read DC volts on the Fluke 107 (`~1.8 V` vs `~3.3 V`). Never feed 3.3 V into a 1.8 V pad.
3. **Never connect Bus Pirate `VOUT` to the camera:** the camera runs on its own battery; `VOUT` is only used internally (if needed) to set Bus Pirate's I/O logic level matching the measured pad voltage.
4. **Listen-only first (high-Z input + 1 kΩ series resistor):** confirm `cksum: da0e != 8e05` / `Entering SP-Boot` / `SPBoot>` prints cleanly at `115200 8N1` on your Mac before ever connecting or driving UART RX.
5. **Only after `SPBoot>` is confirmed:** connect Bus Pirate TX through a **1 kΩ series resistor** to camera UART0 RX and run the 4-command rescue sequence in §4.
