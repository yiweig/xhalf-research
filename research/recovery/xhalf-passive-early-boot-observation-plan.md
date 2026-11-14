# X half (X-HF1) — proposal for passive early-boot observation

**Task:** T-086 (documentation / planning). **Status: PROPOSAL FOR OWNER REVIEW — NOT PERMISSION.**
**No device contact, probing, connection, transmission, disassembly, extraction or firmware modification was performed for this document, and none is authorized by it.**
**Hardware source:** `research/recovery/T-085-uart-hardware-evidence.md` (commit `b3e1f92`). **Software context:** `research/decisions/h12-h13-evidence-state-2026-11-13.md`.

---

## 0. Why this document exists

The H12/H13 evidence state is stuck at a specific boundary: the supplied firmware contains real execution mechanisms, but the missing evidence is no longer in the supplied bytes. The two candidate evidence categories are (i) an earlier-stage artifact we do not have, and (ii) a passive observation of the device's own early boot. This document scopes (ii) honestly. It does **not** assert that a UART exists, that a pad is a UART, that a particular voltage or baud rate is correct, or that a capture will produce anything.

The T-085 hardware review found that **no candidate UART or serial test interface on the X half main board is grounded**. The blocker is hardware identification — specifically electrical identification of unlabelled pads — not a shortage of physical candidates. That finding governs every section below.

> **Bottom line for the owner.** A passive capture is worth considering only after (1) a purely static check finds a UART instance actually muxed on this board's init path, and (2) a qualified electrical map identifies a pad's function, logic level and ground. Neither exists today. The static check is offline and needs no approval; the electrical map and any capture need separate, explicit owner approval.

---

## 1. Research objective and the six questions this plan is scoped to

The objective is **not** to "get a shell" and **not** to test a firmware modification. It is to determine whether this device exposes a readable early-boot transcript, and — if it does — what that transcript can and cannot establish about the pre-main boot stages.

This plan is scoped to six decision questions:

1. **Does the X half emit any serial output at power-on?**
2. **Which stage speaks first, and in what order do BootROM, a pre-main loader, the updater, ThreadX and Linux appear?**
3. **Does any pre-main stage print a selector decision, a recovery prompt, or a failure message on a healthy boot?**
4. **What electrical and framing parameters would a capture need — logic level, ground reference, bit rate, framing — and can any of them be established without assuming a sibling device's values?**
5. **Can a healthy-device capture distinguish a pre-main recovery stage from main-application-dependent code?**
6. **What would a capture change in the H12/H13 evidence state, and what would remain UNKNOWN?**

Question 5 is the hard one. Section 8 states the limits explicitly.

**Out of scope:** sending any byte to the device, entering any service/ISP/calibration mode, forcing a strap, inserting a trigger file, modifying firmware or media, or testing a broken-main condition.

---

## 2. Hardware evidence summary (from T-085)

### 2.1 The finding that governs the plan

**No photograph-grounded UART pad assignment exists.** The three internal-photo exhibits contain no textual or silkscreen identification of any test point, header, console or debug interface: the PDF text layer of all 30 pages contains only the report header, page number, `(NN) EUT Photo` captions, and on two pages `RF Module` / `RF ANT`; there are zero hits for `UART|serial|console|debug|test|jtag|header|connector|TP<n>`. This is a **CONFIRMED negative for the exhibits**, not for the camera.

The exhibits also carry **no legible reference designators anywhere**, so no pad can be named — only located.

### 2.2 Per-candidate confidence

| # | Physical feature | Observation | Serial interpretation | Probing needed? |
|---|---|---|---|---|
| **C1** | Two-conductor red harness soldered to two pads beside the NAND; other end a moulded black 2-pin plug (Part 2 p. 5 photo 54; Part 2 p. 8 photo 59; in situ Part 1 p. 11 photo 41) | **CONFIRMED** (pads, wires, plug visible in three photographs) | **Not supported.** Best readings: DC power/battery lead, or film-advance motor lead. Two conductors, red insulation and a moulded 2-pin plug are not UART-shaped. **The 2-wire harness is almost certainly power/motor, NOT serial.** | Yes — continuity/voltage map would settle power vs motor; no power needed for continuity |
| **C2** | Column of three large solder-wetted rectangular pads on the board edge carrying the `YG03A0QE40J111` silkscreen (Part 2 p. 9 photo 61, rect R2) | **CONFIRMED** (three mask-opening pads, solder present, no component fitted) | **UNKNOWN.** This is the **best shape-match** for a 3-conductor serial tap, but there is no positive evidence beyond pad count. Alternatives survive equally: 3-wire cable tab, battery/switch/LED connection, antenna/ground tab, unpopulated 3-terminal footprint, unrelated aligned vias. | Yes — the best physical candidate; needs electrical ID |
| **C3** | Column of four small solder-wetted pads at the bottom-left edge of side B (Part 2 p. 5 photo 54, rect R3) | **CONFIRMED** (four bright pads, ≈0.8×1.0 mm at ≈1.4 mm pitch, ±8 %) | **UNKNOWN.** Equally consistent with **two unpopulated 2-terminal passive footprints** as with a 4-pad solder-tab row. | Yes; a higher-resolution photo may separate pads from footprints |
| **C4** | Two unpopulated 2-pad footprints immediately adjacent to C1 (photo 54/59) | **CONFIRMED** (bare mask openings, no component, no solder) | **Not supported.** Two-pad footprints are the most common thing on any PCB. | Low value |
| **C5** | Board-to-board / flex connectors (long dual-row ≈60 contacts; wide FFC sockets) | **CONFIRMED** (connectors present) | **UNKNOWN.** A UART could be routed through one; this is not falsifiable from photographs. A 60-way pin-out is not a probing-first task. | Yes, but not first |
| **C6** | USB-C receptacle (the only external digital port) | **CONFIRMED** (receptacle present) | **UNKNOWN** whether any serial/monitor channel is carried; the firmware monitor transport is unresolved (T-072 §2.3). | No probing needed — enumeration is externally observable |
| **C7** | No labelled debug header / no `TP`/`TX`/`RX`/`UART` silkscreen | **CONFIRMED negative for the exhibits** | — | A new teardown photo set could overturn it |

**Not found in any exhibit:** JTAG/SWD header, pogo-pin array with a locating frame, keyed 3/4-pin serial connector, or any silkscreen legend resembling `TX`/`RX`/`GND`/`DBG`/`CON`.

### 2.3 What is *not* established, and must not be imported

| Statement | Grade | Basis |
|---|---|---|
| The V50-class SoC has UART peripherals (≥3 RX pin-functions named) | **CONFIRMED for the software**; capability inferred for silicon | String table in both stages: `PeriUART0/1/2Rx` |
| The camera's Linux component is configured with `console=ttyS0,115200` | **CONFIRMED** (bytes present) | `console=ttyS0,115200` in the AMP ATAG path |
| A UART is bonded to a pad on this board | **UNKNOWN** | No photo, no schematic, no pin-mux trace |
| Which UART port / which pins | **UNKNOWN** | No pin-mux analysis exists |
| Baud rate of any boot-stage output | **UNKNOWN** | `115200` is a Linux cmdline value and a sibling-device observation, not a measurement of this device |
| Logic level (1.8 V vs 3.3 V) | **UNKNOWN — do not assume 3.3 V** | The only 3.3 V datum is an iCatch V37M sibling; driving a 1.8 V pad with a 3.3 V adapter is a real damage risk |
| A serial tap is reachable in the assembled camera | **UNKNOWN** | C1/C2 pads sit on board faces the chassis covers |

**Model-level caveat.** The photographed unit is confirmed to be a Fujifilm camera whose lens and battery match the X half, but no page shows `W2Z-02100008`, `FF240003` or `X-HF1`. Every hardware statement here is a statement about *the photographed unit*; read as an X-half statement it is **PROVISIONAL (strong)**.

**Sibling caution.** The iCatch V37M source in `research/protocol/external-v50-family-boot-evidence.md` §4 captured a boot log at **3.3 V, 115200 8N1**, and reports an `SP-Boot>` prompt with `uartld` loading to `0x3f000000`. That is a different SoC and a different board. It is a **lead** for what to look for, not a specification for this camera. Do not import its voltage, baud rate, pinout or command set.

---

## 3. Electrical and device-safety assessment

This section is deliberately conservative. Nothing here is a measurement; it is a list of unknowns that must be resolved before a probe touches the board.

### 3.1 Unknown logic voltage

The logic level of any candidate pad is **UNKNOWN**. T-085 explicitly warns against assuming 3.3 V from the V37M sibling. A receive-only adapter is not necessarily harmless:

- An adapter input may have protection diodes to its own supply; an unpowered or powered adapter can clamp or load the line.
- Some adapters present a pull-up to their VCC on the RX line; that is a source, not a passive load.
- Input thresholds differ: a 3.3 V-oriented input may not reliably read a 1.8 V high, and a 1.8 V-oriented input may be damaged by a 3.3 V line.
- The safe operating range and input impedance must be known **before** connection, not inferred from a product description.

### 3.2 Ground reference and fault paths

- No ground pad is identified in the exhibits. "Ground" cannot be assumed from a pad's shape or position.
- The camera is battery-powered and normally floating. A capture device powered from a laptop or mains may introduce an earth reference. Bonding the camera's ground to that reference can create a fault path through the capture device, the laptop, or the power supply.
- If the camera is also connected to USB or a charger, the ground/earth topology changes again. A capture plan must specify **one** power source and **one** ground reference, and must verify isolation rather than assume it.
- An isolated capture front end reduces ground-loop risk **if** its isolation is real and verified; a "floating" laptop is not isolation.

### 3.3 Accidental drive, short and ESD

- C2 pads are small and closely spaced; a probe slip can bridge a pad to an adjacent trace or component.
- Soldering a wire to a pad carries rework risk (lifted pad, thermal damage) and creates a permanent attachment that can later short or strain.
- A probe or wire can short to the shield, chassis or an adjacent component during handling.
- ESD damage is possible even on a bench; anti-static precautions are mandatory for any opening.

### 3.4 Power domains and sequencing

- A pad may be at 0 V, on a standby rail, on a switched rail, or actively driven. Which domain it belongs to is **UNKNOWN**.
- Connecting a probe before power-up can load a rail or hold a node; connecting after power-up risks a hot-plug transient.
- The device's power sequencing and reset behavior are not documented in the approved artifacts. A capture plan must not assume that "power on" is a single clean event.
- A pad could be a **boot strap** rather than a signal. Loading or grounding it could change the boot mode — a state change, not an observation.

### 3.5 Opening and handling

- The internal-photo exhibits show a densely packed board with shields, flex cables, a lens/sensor assembly and a battery. There is no service manual or board-view drawing for `YG03A0QE40J111`.
- Clips, adhesive, flex connectors and shields can be damaged during opening. Dust or fingerprints on the sensor/lens are a real risk.
- The camera may be out of warranty or may become unserviceable after opening. This is an owner decision, not a research assumption.

### 3.6 Can a "passive" connection alter behavior?

**Yes.** "Passive" describes the intent (no transmission), not the electrical reality. A probe or adapter can alter behavior through:

- input capacitance and leakage on a high-impedance or high-speed node;
- a ground bond that creates a new current path;
- adapter pull-ups or protection networks that source/sink current;
- physical loading of a connector or pad;
- a pad that is a strap, reset, or enable rather than a data signal.

Therefore a receive-only tap is **lower risk than a transmit-capable tap**, but it is not risk-free and cannot be assumed invisible to the device.

### 3.7 Noncontact alternatives

These are not substitutes for a UART capture, but they carry no pad risk and should be considered first:

- **USB enumeration** from a host: externally observable, no opening, but it tests a different hypothesis (does a boot stage expose a USB endpoint before the main application?). Connecting USB is not electrically passive either, but it uses the designed external port.
- **Power-rail current signature** during boot: requires a current probe or a series shunt; still a physical intervention, but no unknown pad.
- **LED/display/acoustic/thermal behavior**: purely external; coarse, but can correlate with boot phases and power cycles.
- **Higher-resolution or additional teardown photographs**: no electrical risk; T-085 identifies this as the cheapest evidence upgrade and the way to resolve C2/C3 and register photo 61 to photo 54.
- **Public FCC exhibits not yet examined** (test-setup photos, SAR, antenna specification): documentary only; T-085 lists them as not retrieved, a proposal rather than a finding.

### 3.8 Safety conclusion

No physical capture proposal can be grounded today. The minimum prerequisites are a **static pin-mux target** and a **qualified electrical map** (pad function, logic level, ground, and whether the pad is a strap or a driven signal). Until both exist, a capture is a fishing expedition with a real risk of driving an unknown-voltage pad.

---

## 4. Static-first prerequisite (offline; no owner approval needed)

This is the **first** thing to do, and it may end the observation plan without any hardware work.

### 4.1 What to find

In the already-approved slices only (`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, SHA-256 `4bdcdb06…8976`; `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, SHA-256 `80350bd2…923`):

1. **The consumer of the `PeriUART0Rx` / `PeriUART1Rx` / `PeriUART2Rx` name block.** A pin-function name table is the obvious candidate; find the table, its indexing, and the function that reads a name and programs a pin-mux register.
2. **Any pin-mux programming** that selects a UART function on a pin: the register write, the pin/function encoding, and the call site that performs it during board/SoC initialization.
3. **The UART base address and console instance.** Which UART instance (0/1/2) is used, what its MMIO base is, and whether it is initialized on this board's init path.
4. **The command-monitor transport.** The updater's line reader `0x40009944` reads through a hook at `[ctx+0x290]`; find the installer of that hook and whether it binds to a UART instance or to USB-CDC. This connects the `cmd>`/`boot` monitor to a physical transport — or shows that it does not.

**If no UART is muxed on this board's init path, the observation has no target.** That is a legitimate and useful negative: it closes the physical question without touching the camera.

### 4.2 Where the strings are

Verified by T-085 against `firmware/original/2.00/FPUPDATE.DAT` (`3c1c6629…755d68`), absolute container offsets, `[start,end)`:

| String | Range | Stage |
|---|---|---|
| `PeriUART0Rx` | `[0x9BBE6,0x9BBF1)` | A (updater) |
| `PeriUART0Rx` (2nd copy) | `[0x9ACFE2C,0x9ACFE37)` | B (main app) |
| `hal_peripheral_uart` | `[0x9BFE3,0x9BFF6)` (A), `[0x9AD0B6A,0x9AD0B7D)` (B) | both |
| `please enter command :` | `[0x922F5,…)` | A |
| `uartfw` | `[0x92EF6,…)` (A), `[0x9B32A86,…)` (B) | both |
| `115200` | `[0x9ABE2EC,0x9ABE2F2)` | B |

The strings establish that the platform software knows about three UART **receive pin-functions**, a command monitor and a shell verb named `uartfw`. They do **not** establish which instance the console uses, which pins are muxed, whether any UART is bonded to a pad, the logic level, or the monitor's baud rate.

### 4.3 Search discipline

- Work from the slice hashes and the **PROVISIONAL** `VA = 0x40000000 + offset` mapping. Record both VA and container offset for every cited site.
- For each string, find literal-pool references, not just byte occurrences. Then find the table that contains the string address, the index that selects it, and the register write that consumes the selected function.
- Treat a table entry as a **candidate**, not a function assignment, until the write and its register field are decoded.
- Use an independent decoder or a second tool for any consequential register/field claim; record the exact instruction word and operands.
- Bound the search to the approved slices. Do **not** extract, decompress or analyze new components.

### 4.4 Stop conditions for the static check

- **No consumer of the `PeriUART*` names is found in the approved slices.** Then the pin-mux knowledge lives in an unavailable boot ROM or an unapproved component. Record the negative, its exact search scope and blind spots, and **stop before any physical proposal**.
- **A table is found but no pin-mux write can be resolved.** Record the table and the unresolved write; do not infer a pad.
- **A UART is muxed but only on a peripheral/expansion interface** (e.g. the wireless module's Bluetooth UART). That is not a debug console; T-085 explicitly warns that the AP6256's Bluetooth host interface is UART and would be a false positive.
- **The monitor hook resolves to USB-CDC, not UART.** Then a UART capture is not the monitor's transport; record it and reassess (USB enumeration may be the relevant observation, but that is a separate plan).

### 4.5 What the static check can and cannot prove

It can prove that a given UART instance is or is not muxed on a named init path, and it can name the register field and the pin function. It **cannot** prove that the pin is bonded to an accessible pad, that the pad is the one in photo 61, or that the boot stage prints anything. It also cannot see the boot ROM, table-driven register writes whose table is built at runtime, or a strap-dependent mux. Those are stated blind spots, not gaps to paper over.

### 4.6 Deliverable

A short, task-owned static report (path assigned by the research lead; this document does not create a task) containing: the exact instructions and ranges, the table/consumer identification, the pin-mux register write, the UART base/console instance, the monitor-hook installer, a negative result if applicable, and a single conclusion: **target found / no target / inconclusive**. No hardware work follows automatically from a "target found"; it only makes an electrical map worth discussing.

---

## 5. Contingent receive-only workflow

**This section applies only if §4 finds a UART target and the owner separately approves a physical step.** It is a workflow sketch for review, not a procedure to execute now.

### 5.1 Preconditions (all must hold)

| Gate | Requirement |
|---|---|
| G0 | Static check (§4) identifies a UART instance muxed on this board's init path, with a named pin/function and a plausible pad correspondence |
| G1 | Owner gives explicit, written approval for the specific physical step, with a stated scope and stop conditions |
| G2 | A qualified person produces an **electrical map**: pad function, DC level at power-on, ground reference, continuity to the expected SoC ball or connector, and whether the pad is a strap/driven signal |
| G3 | The capture chain is verified **receive-only** by measurement, not by software setting |
| G4 | The exact equipment, probe attachment, power source, capture settings and abort plan are reviewed before connection |
| G5 | A damage/abort plan exists: who stops, how power is removed, how the device is inspected, and how the owner is informed |

If any gate is missing, **stop**.

### 5.2 Equipment capability requirements (not product claims)

The following are capabilities, not endorsements. No specific model is recommended or assumed.

- **Input range and impedance** compatible with the measured logic level, with a high-impedance input that does not materially load the node.
- **Receive-only signal path.** If a USB-UART adapter is used, its transmit conductor must be physically absent from the connection — not merely disabled in software.
- **Sample rate** high enough to oversample the highest plausible bit rate by several times. Because the bit rate is **UNKNOWN**, capture raw samples at a high rate and decode offline rather than committing to one baud.
- **Raw-sample storage** with timestamps, not only decoded text.
- **Isolation or a verified single ground reference** appropriate to the power source. Do not assume a laptop is floating.
- **No flow-control or handshake conductors** connected.
- **A means to verify, before connection, that the adapter does not source voltage on the signal line** (measure with the adapter powered and the camera disconnected).

### 5.3 How TX is electrically excluded

A "receive-only" claim is only credible if it is enforced in copper:

1. Use a capture channel whose input is high-impedance and whose driver is physically absent.
2. If using a USB-UART adapter, **remove the TX pin from the connector** or leave it unconnected at both ends; verify with continuity that there is no path from the adapter's TX driver to the camera.
3. Do not connect the adapter's VCC to the camera.
4. Disable or remove any pull-up to the adapter's VCC on the RX line; if it cannot be removed, do not use that adapter.
5. Measure the adapter's signal pin with a meter before connection: it must not source a voltage.
6. Use exactly one signal conductor plus one ground conductor. No second signal, no handshake, no VCC.
7. Any series resistor, level shifter or protection network must be specified by a qualified person **after** the voltage measurement; do not improvise one.
8. Re-verify the receive-only property after every re-cabling.

If these cannot be guaranteed, the capture is not receive-only and must not proceed.

### 5.4 Compatibility prerequisites

- **Logic level:** the adapter/capture input threshold must be compatible with the measured high and low levels. If the level is unknown, do not connect.
- **Ground:** a common, verified reference. If the capture device is isolated, verify the isolation; if not, use a single power source and a verified ground topology.
- **Framing:** do not assume 8N1. Capture raw, then test 8N1, 8E1, 7E1 and both polarities offline. Framing is a hypothesis, not a setting to trust.
- **Bit rate:** do not assume 115200. It is a Linux cmdline value and a sibling observation; the boot stage's rate is unknown. Search candidate rates offline against the captured edge timing.
- **No flow control, no inversion assumption, no break detection dependency.**

### 5.5 Capture procedure (sketch, not authorization)

1. Record the camera's initial state: model/marking, firmware version, battery level, card state, LED/display behavior, any prior repair. Photograph the board before opening and after attaching.
2. Work anti-static. Open only as far as the approved scope requires. Do not disturb the lens/sensor, shields or flex cables beyond what is necessary.
3. Attach the ground conductor first, then the signal conductor, using the method the qualified person specified. Do not attach to any pad whose function/voltage is unverified. Do not solder unless that is the approved method.
4. Before applying power, verify: no continuity from adapter TX to the camera; adapter signal pin high-Z; ground continuity as intended; no short between signal and ground or adjacent pads.
5. Start the capture **before** applying power. Confirm the capture is running and the channel is recording raw samples.
6. Apply power in the normal way (battery or approved DC source). Do not press buttons, insert a card, or connect USB unless that is part of the approved plan.
7. Capture through the boot window and a fixed post-boot interval. Do not interact with the device during the capture.
8. Remove power normally. Stop the capture. Photograph the setup and record the timebase/settings.
9. Repeat the capture on at least three power cycles with the same setup.
10. Preserve the raw samples before any decoding. Decode offline; do not transcribe only the text.

### 5.6 Valid-capture definition

A capture is **valid** only if all hold:

- the electrical pre-checks in §5.3–§5.4 passed and are recorded;
- the capture spans pre-power to a defined post-boot time with no dropped samples;
- at least one channel shows a stable idle level and a repeatable framing structure across at least three power cycles;
- offline decoding at a consistent bit rate/framing yields structured, repeatable content (not random bytes);
- no byte was sent to the device and no device state was intentionally changed.

If only noise is captured, the result is **"no valid capture"**, not "the device has no UART". A negative requires ruling out pad identity, logic level, ground, bit rate, polarity and framing — and even then it is scoped to the tested pad and setup.

### 5.7 Boot phases to annotate

Use observed markers only; do not assume timings.

| Phase | Label | What may be observed |
|---|---|---|
| T0 | Power applied | supply ramp, current step, LED/display change |
| T1 | BootROM | unknown; may print nothing, may print a banner, may enumerate USB |
| T2 | Pre-main loader / possible `SP-Boot` | family-only expectation; a prompt or failure text would be significant |
| T3 | Updater / command monitor | only if the updater is selected; `cmd>`/`please enter command :` are DETECTED strings, not observed behavior |
| T4 | ThreadX main | camera application startup; may log to a different transport |
| T5 | Linux / AMP secondary | `console=ttyS0,115200` is a Linux cmdline value, not proof of a boot-stage UART |

A transcript that starts at T3 or T4 does not prove a pre-main stage. A transcript that starts at T1/T2 is interesting but still not proof of broken-main independence.

### 5.8 Log and timing preservation

Preserve, for every capture:

- the raw logic samples (not only decoded text), with sample rate, channel count, probe type/attenuation and capture-device settings;
- the timebase and the power-on timestamp relative to the first sample;
- the exact wiring (which pad, which conductor, ground point), with photographs;
- the camera state (battery, card, buttons, USB), ambient conditions, and any observed LED/display behavior;
- a SHA-256 of each raw file and a run log;
- the decoder settings and candidate bit rates tested;
- any anomaly, including resets, repeated banners, or gaps.

Do not overwrite a raw capture with a decoded/edited version. Keep the raw file immutable.

### 5.9 Distinguishing UART from noise

A UART-like signal typically shows: a stable idle level, consistent bit-cell timing, low framing-error rate at one candidate rate, repeatable structure across power cycles, and often printable/structured content. Noise typically shows: no stable idle, no consistent bit cells, no repeatable framing, and no cross-boot structure.

Do **not** treat a single byte, a random edge, or a plausible ASCII substring as a UART. Require repetition across at least three power cycles and a consistent decode at one rate/framing. If a prompt-like string appears, **do not reply**; preserve the capture and stop.

### 5.10 Preserving device state

- Use the normal battery or approved DC source; do not introduce a bench supply unless that is specifically approved and its limits are set before connection.
- Do not insert an SD card, a trigger file, or any media; an unknown card can change the boot path.
- Do not press buttons or enter any service/ISP/calibration combination.
- Do not connect USB unless the approved plan says so; USB can change power/ground topology and enumerate a different personality.
- Do not probe any pad outside the approved set.
- Keep the camera assembled as far as the approved access allows; protect the sensor/lens and flex cables.
- Record any behavior change immediately and stop if it is unexpected.

---

## 6. STOP conditions

Stop immediately, remove power if safe, and report to the owner if any of the following occurs:

1. **Static check finds no UART muxed on this board's init path** — no physical proposal is grounded; stop before hardware.
2. **Pad identity, function or logic voltage is not verified** — do not connect.
3. **Unexpected power behavior** — brownout, repeated reset, overheating, smell, smoke, or a supply current outside the expected range.
4. **Receive-only cannot be guaranteed** — adapter drives the line, TX cannot be physically removed, ground reference uncertain, or a pull-up cannot be disabled.
5. **Damage signs** — lifted pad, cracked component, damaged flex, screen/display anomaly, or the camera no longer boots as before.
6. **Unexpected state change** — the camera enters an update/ISP/calibration mode, enumerates differently, shows a new LED pattern, or behaves differently from the recorded baseline.
7. **A prompt or command interface appears** — do not send anything; stop and preserve the capture.
8. **The work requires out-of-scope probing** — SoC balls, desoldering, injecting a signal, forcing a strap, or any operation beyond the approved pad set.
9. **Anyone proposes sending data, forcing a mode, inserting a trigger file, modifying firmware/media, or testing a broken-main condition** — stop; that is outside this plan and outside the project's authorization.

---

## 7. Prohibited content and out-of-scope actions

This plan does **not** propose, and must not be read as proposing:

- any specific pin assignment, pad name, voltage, baud rate, framing or command set for the X half;
- any injection, forcing, strap manipulation, calibration entry, trigger-file generation, or corruption test;
- any write to firmware, NAND, SD card or settings;
- any USB ISP / vendor-request exchange, `uartld`/`usbld` use, or FRM.exe operation against the camera;
- any deliberate broken-main condition;
- any claim that a capture would prove recovery.

These are excluded even if a sibling device or a public source describes them.

---

## 8. What a capture could and could not establish

**Could establish (if a valid capture exists):**

- that a serial output exists on the tested pad at the tested level/rate;
- the order and rough timing of boot stages that print;
- text that may name a stage, a selector decision, a failure reason, a version/build, or a prompt;
- whether the `cmd>`/`please enter command :` monitor is on this transport (if it prints);
- a **plausibility** signal for a pre-main stage, to be checked against an earlier-stage artifact.

**Could not establish:**

- that a recovery stage is entered when the installed main is broken;
- that any stage survives a corrupt main, or that a restore procedure works;
- that a prompt is safe to use, accepts commands, or is not main-application code;
- that the pad is a debug console rather than a peripheral UART (e.g. the wireless module's Bluetooth UART);
- that the boot stage's output is complete (it may print only on failure, or not at all);
- that the destination memory for any loader is executable;
- H12 or H13 as CONFIRMED.

A normal boot log is an observation of the **success path**. It cannot prove broken-main independence. That inference requires an earlier-stage artifact or a controlled failure-path experiment; the latter is prohibited because it risks an unrecoverable device.

---

## 9. Provenance and limits of this document

- Hardware statements are T-085's, quoted/narrowed; T-085 is the source for every pad observation and every negative. This document adds no new photograph reading and no measurement.
- Firmware strings and stage ranges are from T-085 §4, verified against `firmware/original/2.00/FPUPDATE.DAT` (`3c1c6629…755d68`). No binary was re-opened for this document.
- The model-level link (photographed unit → X half) is **PROVISIONAL (strong)** per `findings/confirmed.md` item 8.
- No device was contacted. No probe, adapter, logic analyzer, multimeter or camera was used.
- If any statement here conflicts with T-085, T-085 governs for hardware observations; if it conflicts with the validated disassembly reports, those reports govern for software.
