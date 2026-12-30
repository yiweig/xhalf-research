# Fujifilm X half (`X-HF1`) — Step-by-Step Disassembly & UART Exploration Plan

**Date:** 2026-12-23 (updated 2026-12-30 — **RECOVERY COMPLETE & CLOSED**: camera unbricked, restored to genuine stock `2.00`, lens verified working)  
**Status:** Phases 0–6 **COMPLETE** & post-rescue `LENS ERROR` **RESOLVED** (see `research/recovery/2026-12-30-uart-rescue-execution-and-findings.md`); ready for Phase 7 reassembly.  
**Scope:** Hands-on bench procedure from dry-run gear warm-up (Phase 0) through minimal disassembly (Phase 1), electrical pad identification (Phases 2–3), listen-only UART `TX` capture (Phase 4), safe `RX` identification and read-only `SPBoot>` proof (Phase 5), and — only on explicit go — the verified 3-word volatile rescue & same-session stock revert (Phases 6–7).

**Canonical references (all byte-verified & independently reconciled):**
- Rescue notes & root cause: `research/recovery/2026-12-17-spboot-uart-rescue-notes.md`
- Reconciled readiness package (T-465/T-466/T-467/T-468): `research/recovery/T-465-T-466-reconciliation.md`
- Console gating verdict (ungated in software): `research/recovery/T-467-console-gating-evidence.md`
- 3-word stage-gate verification: `research/recovery/T-468-3word-rescue-validation.md`

---

## The Five Golden Rules (Read Before Every Phase)

1. **Battery OUT whenever anything moves.** Never turn a screw, unplug/plug a ribbon, move an SP10 probe needle, or change a breadboard wire while the battery is in the camera.
2. **NEVER connect Bus Pirate `VOUT/VREF` (Pin 1) to the camera.** Cap the Pin 1 clip with electrical tape during Phase 0. The camera always powers itself from its own `NP-W126S` battery.
3. **Measure DC voltage with the Fluke 107 BEFORE connecting Bus Pirate 6.** BootROM PA-0 sets no UART0 RX pull-up/down, so the bench owns the pad voltage (`~1.8 V` vs `~3.3 V`). Never connect Bus Pirate to any pad above `3.6 V`.
4. **Always put a `1 kΩ` resistor in series** when probing `RX` or connecting Bus Pirate `TX` (and preferably `RX` too). Never short an unverified pad directly to `GND`.
5. **Standing `.brn` rule (`AGENTS.md`):** Before any SD card enters the camera, verify it contains **zero** `.brn`/`*.brn` or `firmware*` files and holds genuine stock `FPUPDATE.DAT` (SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`).

---

## Pre-Flight Equipment Checklist

| Item | Specific Model / Spec | Needed Starting |
|---|---|---|
| Screwdrivers & tools | iFixit Pro Tech Toolkit (**JIS `J00` & `J000`**, plastic spudgers, ESD tweezers, ESD wrist strap) + Magnetic Project Mat | Phase 1 |
| Multimeter + fine tips | Fluke 107 + Probe Master `8017S` gold-plated fine needle leads | Phase 0 / 2 |
| Hands-free probing | Sensepeek `PCBITE-7028` (insulated A4 magnetic baseplate, PCB holders, 4× SP10 probes, Dupont & banana wires) | Phase 0 / 3 |
| UART / Logic bridge | Bus Pirate 6 + Bus Pirate 5/6 Probe Cable Set + USB-C cable to Mac | Phase 0 / 4 |
| Breadboard | Global Specialties `EXP-300E` | Phase 0 / 4 |
| Series protection resistors | `1.0 kΩ` 1/4 W axial resistors *(any `470 Ω`–`2.2 kΩ` through-hole resistor works)* | **Phase 4–5** *(blocks Phase 5)* |
| Magnification & lighting | 6" real-glass 2.25×/4× LED clamp magnifying lamp | Phase 1 |
| Tape | Electrical tape (cap Bus Pirate `VOUT`), low-tack painter's tape (hold battery/wires gently on bench) | Phase 0 |
| Camera consumables | Fully charged `NP-W126S` battery (`100%`) + clean SD card with verified stock `FPUPDATE.DAT` | Phase 0 / 3 / 6 |

> **If `1 kΩ` resistors are still in transit:** Phases **0, 1, 2, and 3** need zero resistors and can be completed safely while waiting. Hold **Phase 5** (and ideally **Phase 4**) until resistors are on the bench.

---

## Phase 0 — Bench Warm-Up (Camera Stays Closed & Off)

**Risk:** 🟢 None (camera is not opened or touched).  
**Goal:** Verify every tool works and remove surprises before opening the camera.

### 0.1 Prepare & verify the stock revert SD card
1. Insert a clean SD card into your Mac and format/check that the root contains **no `.brn` files and no `firmware*` files**.
2. Copy genuine stock `firmware/original/2.00/FPUPDATE.DAT` to the SD card root as `FPUPDATE.DAT`.
3. Verify the hash directly on the mounted SD card:
   ```bash
   shasum -a 256 /Volumes/<YOUR_CARD>/FPUPDATE.DAT
   ```
   Confirm exact match:
   ```text
   3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
   ```
4. Eject cleanly and set the SD card aside in a labeled spot until Phase 6.

### 0.2 Charge the camera battery
Charge the `NP-W126S` battery to **100%** so you have ample margin for exploration and the uninterrupted ~5-minute stock flash in Phase 6.

### 0.3 Connect to Bus Pirate 6 on macOS & cap `VOUT/VREF`
There is **no separate desktop app or driver to install** — Bus Pirate 6 runs its own interactive CLI inside the device and exposes it as a standard USB serial port.

1. Plug Bus Pirate 6 into your Mac with a **data-capable USB-C cable** (its small screen will light up) and plug the Bus Pirate 5/6 probe cable harness into its 10-pin header.
2. **Immediately wrap electrical tape around the Pin 1 (`VOUT/VREF`) clip/end** so it can never accidentally touch the camera board.
3. Verify the 10-pin header mapping directly against Bus Pirate 6's onboard screen/silkscreen:
   - **Pin 1:** `VOUT / VREF` *(taped off — NEVER connected to camera)*
   - **Pin 6:** `IO4` → **`TX`** in UART mode (Bus Pirate output → camera `RX`)
   - **Pin 7:** `IO5` → **`RX`** in UART mode (camera `TX` → Bus Pirate input)
   - **Pin 10:** `GND` → **`GND`** (black)
4. Open macOS **Terminal** and list the Bus Pirate serial ports:
   ```bash
   ls /dev/cu.usbmodem*
   ```
   You will see **two** entries (e.g., `/dev/cu.usbmodem6buspirate1` and `/dev/cu.usbmodem6buspirate3`). One is the interactive CLI terminal (usually the lower number) and the other is the binary/auxiliary port.
5. Open the first port with macOS's built-in `cu` command (replace `<PORT>` with your actual filename):
   ```bash
   cu -l /dev/cu.usbmodem<PORT>
   ```
   Press **Enter** once or twice — you should see the Bus Pirate prompt:
   ```text
   HiZ>
   ```
   *(If nothing appears when you press Enter, quit `cu` by pressing **Enter**, then typing **`~.`** (tilde then dot), and try the second `/dev/cu.usbmodem*` device. Tip: typing `?` at `HiZ>` prints the built-in command menu, and `cu` preserves your normal macOS Terminal scrollback and copy/paste!)*
6. Practice selecting UART mode at the `HiZ>` prompt:
   - Type `m` + Enter → select `UART` → `115200` baud → `8` data bits → `None` parity → `1` stop bit → `None` flow control → normal (non-inverted). The prompt changes to `UART>`.
7. **Important Bus Pirate 6 `VREF` detail (do not skip!):**
   - Bus Pirate 6's onboard `74LVC1T45` level-shifter buffers **require a voltage on `VOUT/VREF` to function** (at `0 V`, the buffers stay in partial power-down / high-Z and will read nothing!).
   - Because Pin 1 is **taped off and disconnected from the camera**, enabling Bus Pirate's internal power supply (`W`) sets the exact internal logic reference voltage (`1.8 V` or `3.3 V`) for `IO4`/`IO5` **without delivering power to the camera**.
   - Practice typing `W` + Enter → `1.8` V (current limit `10` mA), confirming Bus Pirate's LCD displays `1.80 V`, and turning it back off with `w` + Enter (`0.00 V`).

### 0.4 Breadboard loopback test (no camera nearby)
**Quick breadboard primer:** On your `EXP-300E` breadboard, the middle trench splits the board into left (`a–e`) and right (`f–j`) halves. Each **5-hole horizontal row** on one side of the trench (e.g., `10a–10e`) is wired together underneath like a tiny 5-outlet strip. Different numbered rows (`Row 10` vs `Row 15`) are **not** connected to each other.

**Goal:** Wire Bus Pirate's output (`IO4` / `TX`) through a `1 kΩ` resistor directly back into its own input (`IO5` / `RX`) — a hardware `localhost` loopback:

```text
Bus Pirate IO4 (TX) ──► [Row 10, hole b] ── (same row) ── [Row 10, hole a]
                                                                │
                                                          1 kΩ resistor
                                                                │
Bus Pirate IO5 (RX) ◄── [Row 15, hole b] ── (same row) ── [Row 15, hole a]
```

1. Take one `1 kΩ` resistor, bend its two wire legs down at 90°, and push one leg into **Row 10, hole `a`** and the other leg into **Row 15, hole `a`** *(two **different** rows — never the same row!)*
2. Connect **Bus Pirate `IO4` (`TX`)** to **Row 10, hole `b`** (poke a male Dupont jumper wire into `10b` and clip the `IO4` probe hook to the wire, or clip `IO4` directly onto the resistor's Row-10 leg).
3. Connect **Bus Pirate `IO5` (`RX`)** to **Row 15, hole `b`** (or clip `IO5` directly onto the resistor's Row-15 leg).
   *(If practicing before resistors arrive, simply clip `IO4` and `IO5` together via one jumper wire in the same row.)*
4. At the `UART>` prompt in `cu`, confirm Pin 1 (`VOUT/VREF`) is taped off, then turn on internal `VREF` with `W` → `1.8` V, `10` mA limit.
5. Type `bridge` + Enter (transparent UART bridge) and type a few letters — every character you type should echo right back to your screen.
6. Exit bridge mode (press the physical button on Bus Pirate 6, per the on-screen hint) and turn power off (`w` + Enter). Confirm Bus Pirate's LCD reads `0.00 V`.

### 0.5 Fluke 107 + Probe Master `8017S` & PCBite dry run
1. Plug the `8017S` leads into Fluke 107 (`COM` = black, `VΩ` = red).
2. Switch to **Continuity** (beep icon): touch red and black needle tips together → confirm crisp beep and `~0.0–0.3 Ω`.
3. Switch to **DC Volts (`V⎓`)**: measure a known battery (e.g., an AA cell `~1.5 V` or the `NP-W126S` `~7.4–8.4 V`) to confirm polarity and decimal display.
4. Clamp the 6" magnifier lamp over your workspace and practice landing two Sensepeek `SP10` spring probes cleanly onto adjacent breadboard pins/holes until placement feels steady.

---

## Phase 1 — Minimal Disassembly (Battery OUT, SD Card OUT)

**Risk:** 🟡 Mechanical only (tiny screws + one wide orange LCD ribbon). Zero electrical risk while battery is out.  
**Goal:** Expose Side B of the main board without removing the main board or the SD/battery sub-board.

### 1.1 Prep
- [ ] Confirm **battery is OUT** and **SD card is OUT**.
- [ ] Flick the camera power switch **ON for 5 seconds, then back OFF** (bleeds residual capacitor charge).
- [ ] Put on the **ESD wrist strap** against bare skin and clip it to a grounded metal point (or touch a grounded metal chassis frequently).
- [ ] Place the **iFixit Magnetic Project Mat** next to the camera to map screws in their exact physical pattern.

### 1.2 Remove rear cover & flat silver EMI shield
1. **Pick the right JIS bit:** Use **`J00`** wherever it drops cleanly into the screw head with zero play; drop to **`J000`** only for visibly smaller screws where `J00` will not seat. Never use Phillips (`PH00`/`PH000`). Apply steady downward pressure while turning.
2. Remove the rear shell exterior screws and place each screw onto the magnetic mat in its exact camera position (note any screws that are shorter or longer!).
3. Lift the **rear LCD cover** slowly by just a few millimeters — **do not pull it away abruptly**. One wide (~4 cm) orange ribbon flex connects the rear LCD/controls to the main board (FCC `p1-p01-f1.png`).
4. Choose how to handle the rear LCD cover during Phases 2–4:
   - **Option A (recommended for Phases 2–4):** Use a **plastic spudger** (never metal tweezers) to gently flip open the tiny ZIF connector latch, slide the wide orange ribbon straight out, and set the rear cover safely aside on an anti-static surface. *(You will re-seat it with battery OUT before Phase 6.)*
   - **Option B (hinged):** Lay the rear cover flat beside the camera on a book/pad at chassis height with zero twist or tension on the orange ribbon.
5. Remove the screws holding the **flat silver EMI shield** over the main board (`J00`/`J000`), lift the shield straight off, and set it on the magnetic mat.

### 1.3 STOP disassembling here!
- **DO NOT** remove the main PCB.
- **DO NOT** disconnect or remove **`PCB SD CARD BD`** (it carries the 3 battery spring contacts and the SD card slot — keeping it plugged in lets the camera run on its battery and read the SD card in Phase 6).
- **DO NOT** disturb the glossy black teardrop bead on two thin red wires (provisional NTC thermistor — leave it alone).

### 1.4 Photo & Pad-Map Checkpoint
Before touching any probe to the board:
1. Take **2–3 sharp, well-lit overhead + macro phone photos** of the exposed Side B board under the magnifier lamp — specifically capturing:
   - The 3/4-pad copper group (`C2`/`C3` area) and any nearby round test points;
   - Any visible silkscreen markings (`TPxx`, `TX`, `RX`, `GND`, `DBG`, `U0`, etc.);
   - The `PCB SD CARD BD` edge and battery contacts.
2. Assign clear bench IDs (`P1`, `P2`, `P3`, …) to every accessible test pad in the **Appendix Measurement Table** below before starting Phase 2. *(T-466 flagged that earlier FCC crop labels had no committed provenance; your own bench photo becomes the authoritative pad map.)*

---

## Phase 2 — Pass 1: Continuity & `GND` Map (Battery OUT)

**Risk:** 🟢 Very low (no power on the camera).  
**Goal:** Confirm a reliable `GND` reference point and identify which candidate pads are tied to ground.

1. Confirm **battery is STILL OUT**.
2. Set Fluke 107 to **Continuity** (beep mode) with the `8017S` fine needle leads.
3. Press the **black** probe firmly onto a known chassis ground (USB-C metal shell, SD card metal cage, or gold-plated mounting screw ring).
4. Under the magnifier lamp, rest your wrists on the desk and touch the **red** needle straight down (vertically, never dragging across adjacent parts) onto each candidate pad `P1, P2, ...`:
   - **Beep (`< 2 Ω`):** Pad is **`GND`**.
   - **No beep:** Switch Fluke 107 to **Ohms (`Ω`)** and record the steady resistance to `GND` (`Ω` / `kΩ` / `OL`). *(A very low non-beep reading like `10–200 Ω` often hints at a power rail; `kΩ` to `OL` is typical of signal I/O pins.)*
5. Record every reading in the Appendix table. Pick the easiest, most mechanically solid ground point (e.g., USB-C metal shield or a confirmed `GND` pad) for your Sensepeek `GND` clip/probe.

---

## Phase 3 — Pass 2: Live DC Voltage Map (Battery IN)

**Risk:** 🔴 **High care** (camera is powered; a slipped metal probe bridging two pads can short a power rail).  
**Goal:** Find the UART logic voltage (`~1.8 V` vs `~3.3 V`), spot the prime `TX` candidate, and blacklist any `> 3.6 V` pads.

### 3.1 Safe single-pad measurement loop (repeat per candidate pad)
1. **Battery OUT:** Position the camera securely on the Sensepeek `PCBITE-7028` insulated magnetic baseplate (do not pinch any ribbons or underside components).
2. Connect the **black** Fluke lead (via PCBite banana-to-Dupont wire + SP10 probe or insulated clip) to your confirmed **`GND`** point.
3. Land ONE **Sensepeek `SP10` needle** onto the target pad `P_i` under the magnifier lamp, connected to the **red** Fluke lead. Inspect from two angles (or a quick phone zoom photo) to verify the needle touches **only** that single pad and nothing adjacent.
4. Set Fluke 107 to **DC Volts (`V⎓`)**.
5. **Insert the charged battery** gently (confirm it seats cleanly against the 3 spring contacts on `PCB SD CARD BD`).
6. Flick the camera power switch **ON** and watch the Fluke display:
   - Record **`V_boot` (`0–3 s`):** watch closely for a brief dip/flicker right after power-on (classic signature of `UART TX` spitting the boot banner!).
   - Record **`V_steady` (`> 5 s`):** steady voltage once sitting at `SPBoot>`.
7. Flick the camera power switch **OFF** and **remove the battery** before moving the SP10 needle to the next pad `P_{i+1}`.

### 3.2 How to interpret the voltage table

| Observed Voltage | Likely Meaning | Next Action |
|---|---|---|
| `~0.00 V` (not GND in Phase 2) | Floating / unpulled input (`UART0 RX` has **no ROM pull-up** — could read `0 V`!), or inactive signal | Keep as secondary `RX` candidate |
| **`~1.80 V` or `~3.30 V` with brief dip at power-on** | **Prime `UART TX` candidate!** (UART idles HIGH and pulses LOW during boot print) | **Probe FIRST in Phase 4** |
| `~1.80 V` or `~3.30 V` rock-steady | Could be `UART TX` (print too fast for DMM LCD), externally pulled-up `UART RX`, or stiff `VCC` rail | Probe in Phase 4 (listen-only), then test with `1 kΩ`-to-GND in Phase 5 |
| **`> 3.6 V`** (e.g., `5 V` or `7.2–8.4 V` battery) | Power / battery / boost rail | **BLACKLIST — NEVER connect Bus Pirate!** |

> **Record the UART rail voltage (`V_IO`):** Once you see `~1.8 V` (most common on iCatch V50-class SoCs) or `~3.3 V` on the logic pads, write that exact number at the top of your log. Never assume `3.3 V`.

---

## Phase 4 — Pass 3: Listen-Only UART `TX` Capture

**Risk:** 🟡 Low–Medium (Bus Pirate strictly listening; `VOUT` taped off; `1 kΩ` series protection).  
**Prerequisite:** Phase 3 complete (`V_IO <= 3.3 V` known) and `1 kΩ` resistors on hand.  
**Goal:** Capture the exact `SPBoot>` banner cleanly at `115200 8N1` and settle the idle-watchdog residual.

### 4.1 Configure Bus Pirate 6 BEFORE wiring to the camera
1. In your Mac terminal connected to Bus Pirate 6:
   - Confirm **`VOUT/VREF` (Pin 1) wire is taped off** and nowhere near the camera.
   - Mode: `m` → `UART` → **`115200` baud, `8`, `N`, `1`**, flow control `None`, normal polarity.
   - Internal level-shifter reference: run `W`, set voltage to your exact measured **`V_IO`** (`1.8` or `3.3` V), current limit `10` mA.
   - Confirm Bus Pirate's screen displays `1.80 V` (or `3.30 V`) and that **Pin 1 is still physically taped off**.
2. Start transparent UART receive (`bridge`).

### 4.2 Wire listen-only path (Battery OUT!)
1. Confirm **battery is OUT**.
2. **Camera `GND`** → breadboard GND rail → **Bus Pirate `GND` (Pin 10)**.
3. **SP10 needle on prime `TX` candidate** → **`1 kΩ` resistor on breadboard** → **Bus Pirate `RX` (`IO5`, Pin 7)**.
4. Leave **Bus Pirate `TX` (`IO4`, Pin 6) COMPLETELY UNCONNECTED**.
5. Verify under the magnifier lamp that the SP10 needle sits cleanly on the single target pad.

### 4.3 Power on & capture
1. Insert the battery and flick the camera power switch **ON**.
2. Watch your Mac terminal. On the true `UART0 TX` pad, you should see:
   ```text
   cksum: da0e != 8e05
   can't recovery
   (1)ASSERT:load failed
   Entering SP-Boot
   SPBoot>
   ```
3. **Idle-watchdog check (once `SPBoot>` appears):** Do not touch anything for **60–90 seconds**. Confirm the camera stays quietly at `SPBoot>` with no spontaneous reset or garbage (this settles the watchdog and IRQ residuals from T-465/T-466).
4. Save the full raw terminal log!

### 4.4 Troubleshooting Phase 4
- **Nothing prints at all:** Power OFF, remove battery, check Bus Pirate screen confirms `W` is ON at `V_IO` (`1.8 V` / `3.3 V`) and `GND` is solid, then move the SP10 needle to the next `~1.8 V`/`~3.3 V` candidate pad from Phase 3.
- **Garbled/hex characters appear right at power-on:** You likely FOUND `UART TX`! Check: (a) solid common `GND`, (b) `W` voltage matches `V_IO` (`1.8 V` vs `3.3 V`), (c) `115200 8N1` non-inverted.
- **Still silent on all obvious pads:** Stop, power OFF, pull battery, and inspect the board photos together — there may be another test point or pad group (or we can use Bus Pirate 6's built-in logic analyzer to sniff any toggling line at boot).

---

## Phase 5 — Pass 4: Safe `UART RX` Discovery & Read-Only `SPBoot>` Verification

**Risk:** 🟡 Medium (**STOP if `1 kΩ` resistors have not arrived!**).  
**Goal:** Safely locate `UART0 RX`, prove bidirectional commands work, and confirm all 4 pre-patch values (`8e05`, `d350`, `9677`, `8b36`) without writing a single byte.

> **Why we test `RX` with a `1 kΩ` resistor first:** T-467 proved from the bytes that **UART0 TX and RX share one enable pair and have zero software auth/gating** — if the banner printed in Phase 4, the receiver is already ON in software. The only remaining unknown is which physical pad is `RX`, and we must not drive Bus Pirate `TX` into a stiff `VCC` power rail.

### 5.1 Safe `1 kΩ`-to-GND pull-down test (for any `~1.8 V` / `~3.3 V` candidate pads)
*(Skip this sub-step for candidate pads that read `~0 V` in Phase 3 — those are already known not to be stiff `VCC` rails.)*
1. **Battery OUT.** Land an SP10 needle on a candidate `~1.8 V` / `~3.3 V` pad (not the confirmed `TX` pad).
2. Wire on the breadboard: `Candidate pad → 1 kΩ resistor → GND`, with Fluke 107 red lead on the **camera side** of the resistor and black on `GND`.
3. Insert battery, power **ON**, read Fluke DC Volts:
   - **Drops noticeably** (e.g., `1.80 V → 0.05–0.50 V`): weakly pulled-up input → **Strong `RX` candidate!**
   - **Stays pinned near `1.80 V` / `3.30 V`** (`< 0.05 V` drop): stiff power rail (`VCC`) or driven HIGH output → **NOT `RX` — skip it!**
4. Power OFF, remove battery, disconnect the pull-down test resistor.

### 5.2 Wire Bus Pirate `TX` (`IO4`) through `1 kΩ` series resistor (Battery OUT!)
1. Keep the confirmed `TX` listen-only wiring intact (`Camera TX → 1 kΩ → Bus Pirate IO5 / RX`).
2. Wire: **`Bus Pirate TX (IO4, Pin 6) → 1 kΩ resistor on breadboard → SP10 needle on best RX candidate`**.
3. Verify under the magnifier lamp:
   - Both SP10 needles (`TX` and `RX`) sit cleanly on their own pads with zero contact between needles/arms.
   - `VOUT/VREF` (Pin 1) is still taped off and disconnected; `W` is set to `V_IO` (`1.8 V` / `3.3 V`).

### 5.3 Live prompt & read-only verification quartet
1. Insert battery, power **ON**, confirm `SPBoot>` prints.
2. Press **Enter (`\r`)** in the terminal:
   - **Expect:** a fresh `SPBoot>` prompt!
   - **If no echo/response:** per T-467, this is **hardware, not a software gate**. Check: (a) terminal sends CR (`\r`, `0x0D`), (b) `1 kΩ` breadboard continuity, (c) try the next non-`VCC` candidate pad (always battery OUT before moving needles!).
3. Once Enter returns `SPBoot>`, type these **4 strictly read-only commands** (exact case, exact `0x` prefix):
   ```text
   r l 0x40000b94 4
   r l 0x40000ba0 4
   r l 0x40000ba4 4
   r h 0x3f000044 2
   ```
4. **Expected readback:**
   - `0x40000b94` → **`00008e05`** (entry / stage 9)
   - `0x40000ba0` → **`0000d350`** (stage 28 — C1 site)
   - `0x40000ba4` → **`00009677`** (stage 29 — V2/V3)
   - `0x3f000044` → **`8b36`** (Sitting-2 updater's `checksum2` at NAND header `+0x44`)
5. *(Syntax trap check: if `SPBoot>` prints `not found` or help, check **lowercase `l`** and **`0x` prefix** — `w L` or missing `0x` fails silently or misparses.)*

### 5.4 Exploration Complete — Natural Checkpoint
Once all four reads match (`8e05`, `d350`, `9677`, `8b36`), **UART exploration is 100% proven**.
- **Recommended:** Power OFF cleanly, save the capture log and pad map, and verify your Phase 6 physical setup (rear LCD ribbon re-seated, battery secured, verified stock SD card ready) while completely unhurried before starting Phase 6.

---

## Phase 6 — Volatile 3-Word Rescue & Same-Session Stock Revert (Explicit Go Required)

**Risk:** 🔴 **High care** — the 3-word RAM patch is volatile (lost on power-off), so **one uninterrupted powered session** must carry the camera from `j 0x40000200` through the ~5-minute stock `FPUPDATE.DAT` flash.

### 6.1 Single-session physical readiness check (Battery OUT!)
- [ ] **Rear LCD orange flex cleanly re-seated and latched** (if detached in Phase 1), with the rear cover resting flat beside the camera on a pad/book at chassis height (zero ribbon tension) so you can see the screen and press `MENU/OK` and directional buttons.
- [ ] **Top-plate controls** (power switch, shutter/buttons) connected and accessible.
- [ ] **Verified stock `FPUPDATE.DAT` SD card** (`3c1c6629…`, **zero `.brn` or `firmware*` files**) seated in `PCB SD CARD BD`'s SD slot.
- [ ] **100% charged `NP-W126S` battery** firmly seated (secure lightly with low-tack painter's tape if the rear shell normally keeps it from popping out — **zero chance of bump-out during flash!**).
- [ ] Confirmed `TX`, `RX` (both through `1 kΩ`), and `GND` probes positioned cleanly; `VOUT` taped off; Bus Pirate `W` at `V_IO` (`1.8 V` / `3.3 V`) in `bridge` mode.

### 6.2 Execute the verified 11-line command card at `SPBoot>`
Power **ON** and wait for `SPBoot>`. Run **line by line**, verifying every readback before moving to the next line:

```text
r l 0x40000b94 4              # 1. expect 00008e05  (STOP if different)
r l 0x40000ba0 4              # 2. expect 0000d350  (STOP if different)
r l 0x40000ba4 4              # 3. expect 00009677  (STOP if different)
r h 0x3f000044 2              # 4. expect 8b36      (STOP if different)
w l 0x40000b94 0x0000da0e     # 5. RAM-only patch (lowercase 'l'!)
w l 0x40000ba0 0x0000d2e6     # 6. RAM-only patch
w l 0x40000ba4 0x0000966b     # 7. RAM-only patch
r l 0x40000b94 4              # 8. verify 0000da0e
r l 0x40000ba0 4              # 9. verify 0000d2e6
r l 0x40000ba4 4              # 10. verify 0000966b
j 0x40000200                  # 11. re-enter trampoline -> boots normal UI
```

**Hard prohibitions at `SPBoot>`:**
- **NEVER run `loadfw`** (re-runs `+0x200` internally and resets `[0x40000B94]`).
- **NEVER run `cpuinv`** after `w` (discards dirty cache lines).
- **NEVER omit `0x`** or use uppercase `L`.

*(Diagnostic readout: if `chksum: d2e6 != d350` → `stg28 chksum err` ever prints, a stage write did not stick — pull the battery to return cleanly to `SPBoot>` and re-verify steps 5–10.)*

### 6.3 Lift probes & run the stock menu flash (same powered session!)
1. Watch the terminal print `bk OK(...)` and the **normal Fujifilm UI appear on the rear LCD**.
2. **DO NOT POWER OFF.**
3. Carefully **lift every SP10 probe needle and the `GND` lead straight up and move them completely off and away from the camera** (so nothing can slip across the board while you press buttons).
4. On the camera UI, open the standard firmware update menu (`2.00 -> 2.00` — because the flashed C1 APP reports running `CurrVer = 2.00.00`, genuine stock `2.00.06` passes the version gate directly with **no key-swap needed**).
5. Confirm `OK` → confirm power-warning drawer `OK`.
6. **Hands completely off for ~5 minutes** until `"firmware update completed / turn off the camera / version 2.00"`.
7. Turn the power switch **OFF**, wait 5 seconds, then turn it **ON** normally.
8. **Success criterion:** The camera boots cleanly into stock `2.00` on its own with zero probes attached!

*(Optional bonus from T-467: once stock boots cleanly on a future bench session, the APP also runs an ungated `Cmd` console on UART0 where `help` + Enter prints its command list — do not distract yourself with it during the stock flash!)*

---

## Phase 7 — Reassembly & Record-Keeping

1. Power camera **OFF**, remove **battery**, remove **SD card**.
2. Re-install the **flat silver EMI shield** with its original screws from the magnetic mat (check that no flex or thin red thermistor wire is pinched).
3. Double-check the rear LCD's wide orange flex is seated straight and latched.
4. Close the **rear cover** and re-install all exterior screws in their exact original locations from the magnetic mat (`J00` / `J000` — snug, never over-torqued).
5. Insert battery and SD card, power ON, take a test shot, and confirm full normal camera operation.
6. Record the completed bench pad map, voltage table, and captured serial transcript back into `research/recovery/`.

---

## Appendix — Bench Session Log & Pad Measurement Table

### Bench Session 1 (2026-12-25) — Completed Offline / Unpowered Steps

1. **Phase 0 (Bus Pirate 6 warm-up — PASS, camera closed/away):**
   - Hardware & firmware confirmed live via macOS `cu -l /dev/cu.usbmodem<PORT>`: **Bus Pirate 6** (`RP2350B`, firmware `main @ 2deb6a4`, Dec 16 2026).
   - Live UART pin assignment verified directly on hardware: **`IO4` = `TX` (Pin 6)**, **`IO5` = `RX` (Pin 7)**, `115200 8N1`, hardware flow control `None`, non-inverted.
   - Pin 1 (`VOUT/VREF`) taped off; internal `W` enabled at `1.8 V / 10 mA` (`Vreg output: 1.7V, Vref/Vout pin: 1.7V, Current: 0.7–0.8 mA`).
   - Direct loopback (`IO4 ↔ IO5`, resistor-free):
     - Manual UART read/write `["hello" r:5]` returned **`RX: 0x68 0x65 0x6C 0x6C 0x6F`** (`"hello"` — PASS).
     - Transparent `bridge` mode over `cu` echoed typed characters cleanly (PASS).
2. **Phase 1 (Minimal disassembly — COMPLETE, battery OUT, SD card OUT):**
   - Rear cover and flat silver EMI shield removed; Side B of main PCB exposed.
   - Black `PCB SD CARD BD` left installed and undisturbed.
   - Physical geometry confirmed on the `C2/C3` edge pad group (4 pads total, top-to-bottom starting nearest the top-right screw hole): **3 rectangular pads + 1 bottom oval pad**. The top rectangular pad is fully exposed; the second is at the edge; the third and fourth (oval) sit under the left overhang of `PCB SD CARD BD` but were reachable with Probe Master `8017S` fine needle tips without removing the black board.
3. **Phase 2 (Pass 1 Continuity & Resistance to `GND` — COMPLETE, battery OUT, zero power applied):**
   - Measured with Fluke 107 + Probe Master `8017S` fine needle leads against chassis ground (`SD` shield / ground reference).
   - **Key observations (PROVISIONAL until Phase 3 DC voltage & Phase 4 capture):**
     - `C2/C3` exhibits a classic 4-pad layout: **`Pad 1` = `GND` (`0.5–1.0 Ω` beep)**, **`Pad 2` & `Pad 3` = matched `4.95–5.00 MΩ` CMOS I/O pair**, and **`Pad 4` (oval) = drifting/fluctuating** (capacitor-charging behavior consistent with a power/decoupled rail or control line).
     - Round silver test points `TP1`–`TP4` (all fully exposed above the `H274D` crystal, none beeping to `GND`) also contain a matched pair: **`TP1` (`~14 kΩ`) & `TP2` (`~15 kΩ`)**, plus `TP3` (`~5.11 MΩ`) and `TP4` (`~125 kΩ`).
4. **Next session (resume point):**
   - Capture high-res overhead + macro bench photos of the exposed board for permanent pad provenance (per T-466).
   - Run **Phase 3 (Pass 2: Live DC Voltage, Fluke 107 `V⎓`, battery IN, zero resistors needed)** on `C2/C3` Pads 2–4 and `TP1`–`TP4`.
   - Hold **Phases 4–5** until the `1 kΩ` resistors arrive; hold **Phase 6** behind explicit owner go.

### Bench Session 2 (2026-12-30) — Phases 3–6 COMPLETE (Camera Unbricked to Stock `2.00`!)

Full technical write-up in `research/recovery/2026-12-30-uart-rescue-execution-and-findings.md`. Summary:
1. **Resistors verified:** `1 kΩ` resistors passed Fluke `Ω` and breadboard `115200` loopback (`["hello" r:5]` + `bridge`).
2. **Battery recovered:** Initial `0.000 V` across all rails traced to `NP-W126S` discharged to `4.8 V` (below PMIC UVLO); in-camera hardware charger IC recovered it independently of booted firmware (`4.8 V → 6.9 V` in 30 min, then charged full).
3. **Phase 3–5 COMPLETE:** Confirmed `C2/C3` is a `~3.05 V` 4-pin UART0 header (`P1=GND`, `P2=RX 3.041 V`, `P3=TX 3.055 V`, `P4=3.055 V rail`). Live `SPBoot>` banner matched byte-for-byte (`cksum: da0e != 8e05` / `(1)ASSERT:load failed`), ungated, no watchdog reset, and all 4 pre-patch reads matched (`00008e05`, `0000d350`, `00009677`, `8b36`).
4. **Boot 1 discovery:** 3-word patch booted past `stg29 OK` and `View Creat End`, then hit `CORE#0 DEAD (UNDEF)` at `0x40E38584` because `0x40000684..0x400006C0` zeroes `.bss` `[0x40E37C00, 0x40E68880)` — wiping the C1 cave at `0x40E38274` (inside `crt_thr`'s stack `[0x40E381CC, 0x40E385CB]`).
5. **Boot 2 & Stock Revert (SUCCESS):** Added 6-word post-`.bss` volatile RAM bypass at `0x400006C4..0x400006D8` (`cachef 0x400006c4 0x18`) writing `b #0x402093cc` (`0xEACF4454`) to `0x40E38274`. Camera booted cleanly past `stg32 OK` into live Fujifilm UI; probes lifted; genuine stock `FPUPDATE.DAT` (`3c1c6629…`, zero `.brn`) flashed via `2.00 -> 2.00` menu update; camera now boots genuine stock `2.00` independently!
6. **Post-rescue `LENS ERROR` RESOLVED:** Disassembly of `FocusReset2DefProc` (`0x40045E30`) traced `F_Rst_GoDef NG Err:1` / `W2 OK err Code:20` to the focus stepper motor + home photo-interrupter (`[0x1000904E]` bit 4). Re-seating the slightly loose underside snap-in lens-motor B2B connector (Side A `p2-p05-f0.png` `(5.0, 0.8)`, beneath the 3 top ZIF connectors) immediately cleared the error; test photo `DSCF0022.JPG` (`5.34 MB`) captured and previewed cleanly on genuine stock `2.00`. Ready for Phase 7 reassembly.

### Bench Pad Measurement Table (Populated Through Phase 5 — CONFIRMED)

| Bench Pad ID | Physical Location / Shape | Pass 1: Continuity / `R` to `GND` (Battery OUT) | Pass 2: `V_steady` (Battery IN) | Pass 3: `115200 8N1` RX capture | Pass 4: Bidirectional `SPBoot>` | Role / Notes |
|---|---|---|---|---|---|---|
| `C2/C3-P1` | Edge group, top rect (nearest screw hole, exposed) | **BEEP `0.5–1.0 Ω`** | `0.000 V` | — | — | **CONFIRMED `GND`** |
| `C2/C3-P2` | Edge group, 2nd rect (at black board edge) | `4.95–5.00 MΩ` | **`3.041 V`** | Silent | **Confirmed `RX`** (via `1 kΩ` from `IO4`) | **CONFIRMED `UART0 RX`** |
| `C2/C3-P3` | Edge group, 3rd rect (under black board edge; reachable w/ `8017S`/`SP10`) | `4.95–5.00 MΩ` | **`3.055 V`** | **`Entering SP-Boot` / `SPBoot>`** | **Confirmed `TX`** (via `1 kΩ` to `IO5`) | **CONFIRMED `UART0 TX`** |
| `C2/C3-P4` | Edge group, 4th oval (under black board edge) | Fluctuating / drifting | **`3.055 V`** | — | — | `3.05 V` rail (untouched) |
| `TP1` | Round silver dot, top-left above `H274D` (exposed) | `~14 kΩ` | *skipped* | — | — | Not needed (UART found on `C2/C3`) |
| `TP2` | Round silver dot, top-center above `H274D` (exposed) | `~15 kΩ` | *skipped* | — | — | Not needed |
| `TP3` | Round silver dot, right of `D-Q` transistor (exposed) | `~5.11 MΩ` | *skipped* | — | — | Not needed |
| `TP4` | Round silver dot, directly above `H274D` crystal (exposed) | `~125 kΩ` | *skipped* | — | — | Not needed |

**Measured UART logic rail (`V_IO`):** **`~3.05 V`** (`3.041–3.055 V`)  
**Confirmed `GND` point:** `C2/C3-P1` (`0.5–1.0 Ω`) & SD card metal cage  
**Confirmed `UART0 TX` pad:** **`C2/C3-P3`** (3rd from top, next to oval)  
**Confirmed `UART0 RX` pad:** **`C2/C3-P2`** (2nd from top, between `GND` and `TX`)  
**Idle-watchdog check at `SPBoot>`:** **PASS** (no timeout/reset)  
**Pre-patch readbacks:** `0xB94 = 00008e05`, `0xBA0 = 0000d350`, `0xBA4 = 00009677`, `0x3F000044 = 8b36` (**4/4 EXACT MATCH**)
