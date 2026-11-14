# Early-boot evidence acquisition — owner decision memo

**Task:** T-086 (documentation). **Date:** 2026-11-13. **Status:** owner-facing memo; planning only.
**Companion documents:** `research/decisions/h12-h13-evidence-state-2026-11-13.md` (edge map) and `research/recovery/xhalf-passive-early-boot-observation-plan.md` (proposal).
**Hardware source:** `research/recovery/T-085-uart-hardware-evidence.md` (commit `b3e1f92`).

> **No physical device interaction, disassembly, probing, connection, transmission, firmware modification, or experiment is authorized by this document.**

This memo is written to support a decision, not to request a blanket permission. It separates what the research has established, what it has not, what an observation could add, and what would have to be approved first.

**What is being asked of the owner:** not to approve a capture. The memo asks the owner to (1) note that the outcome is HARDWARE IDENTIFICATION REQUIRED, (2) say whether an earlier-stage artifact (BootROM / first-stage / U-Boot / NAND image) is available, and (3) allow the offline static pin-mux check to proceed, since it needs no device access. No physical step is requested.

---

## The decision in one paragraph

The firmware work has reached a real but partial result: the supplied images contain two working-looking execution mechanisms, but the evidence needed to turn either into a demonstrated, reversible capability is no longer in the supplied bytes. The missing evidence is (i) what selects the updater before the installed main application runs, and (ii) whether a loaded destination is executable under the real memory configuration. A passive early-boot observation could, in principle, show the device's pre-main stages on a healthy boot. It cannot show what happens when the main firmware is broken. The hardware review also found that **no UART pad on this board is grounded**: there is no photograph-derived pin assignment, no verified logic level, no verified ground, and no verified baud rate. The recommendation is therefore **HARDWARE IDENTIFICATION REQUIRED** — not "proceed with a capture". The first action is an offline static pin-mux check, which needs no approval and may show that there is no UART target at all.

---

## 1. What is established about custom execution

These are instruction-level results from the approved 2.00 slices, independently validated where noted. They are mechanisms, not demonstrations on a camera.

**Card path (updater).** The updater contains a registered `boot <file>` command. Its handler opens a file, gets its size, reads exactly that many bytes into a heap buffer, publishes `{image, length, entry address}` in a descriptor at `0x3F00D000`, DMA-copies a static 0x800-byte stub into a second heap buffer, and branches into the stub. The stub DMA-copies the file bytes to the operator-supplied address and branches to them (`blx r4` at `0x400124C0`). The two branches are direct instructions. The destination is unvalidated: the default `0x40000000` is the running updater's own base. The unconditional device call on this path (`op 0xA`) is a media reserved-header **read**, not a write; `op 5` is also read-shaped. Within the T-080 scope, no persistent write is required by the plain-file path. Evidence: T-072, validated by T-073; T-079, validated by T-080.

**USB path (main application).** The app contains a vendor-request loader (`0x4F1`/`0x4F7`) whose host-supplied fields become a source pointer, a length and a destination. `0x401E0EA0(op=3, pispBuf, size)` enqueues a type-9 message to the `USBCONTROL` task; when a runtime gate is not set, the handler calls `halusbBulkDataRx(pispBuf, size)`, which copies bytes from the USB controller into `pispBuf` by PIO or DMA. On success, a type-10 message is posted to queue 1; the `USBTARGET` task consumes it and, in the loader personality, reaches the state-6 boot body, which calls the stub loader and branches. The ordering edge is real for the type-10 path. The active target index is entailed to be 0 when the loader runs, though the index has five proven writers and the slot-4 registration is dead. Evidence: T-070, validated by T-071; T-076, validated by T-077; T-081, validated/narrowed by T-082; host serialization in T-067 and item 40.

**What this means in plain terms.** The firmware contains code that can take bytes from a card or from USB and jump to them. That is a genuine capability *in the code*. It is not yet a capability *on the camera*.

---

## 2. What is not proven

| Missing link | Why it matters | Current grade |
|---|---|---|
| **Destination executability** | The code branches to an address; nothing on the card path programs the MMU/cache attributes for that address. On the USB path, the descriptor has XN=0, but CPU0 PRRR/NMRR and cacheability are unresolved. A branch is not proof that the bytes can execute. | **UNKNOWN** |
| **Card-path operational reachability** | The updater must be running and a console must deliver the `boot` command. What selects the updater before main is not in the package; the console transport is unknown. | **UNKNOWN** |
| **USB host-byte delivery** | The device-side drain is proven; that a real host's bulk payload reaches that endpoint on a real X half is not. | **UNKNOWN** |
| **Independence from the installed main** | The validated USB route lives in the main application and is **FALSIFIED** as usable without it. The card route's independence is unknown because the selector is absent. | **FALSIFIED** (USB route) / **UNKNOWN** (card route) |
| **Restore capability** | No write-back or restore procedure has been validated. A read-only NAND image is a candidate baseline, not a recovery procedure. | **UNKNOWN** |
| **A pre-main recovery stage on this device** | A sibling iCatch V37M has an `SP-Boot` fallback; the X half has no primary evidence of one. | **PROVISIONAL (family-only)** |

**H12 (replacement-byte RAM execution)** and **H13 (independent cold recovery)** therefore both remain **UNKNOWN**. Neither is FALSIFIED: the mechanisms exist. Neither is PROVISIONAL-upgraded: the end-to-end evidence does not.

---

## 3. Why observation is worth considering

The case for observation is narrow but real:

1. **It is device-specific.** Sibling documentation cannot tell us what this camera's boot stages print. A capture is the only proposed route that observes *this* device's early boot without modifying it.
2. **It could reveal a pre-main stage.** If the device prints before the main application, the transcript may name a stage, a selector decision, a failure reason, or a prompt. That would be new evidence about the boot order — the exact category that is missing.
3. **It could connect the software to a transport.** The updater contains `cmd>` / `please enter command :` strings and a command monitor whose transport is unresolved. If the monitor prints on a UART, the observation would connect the validated `boot` command to a physical channel.
4. **It is relatively low-risk compared with writing.** A receive-only tap is far less dangerous than USB ISP, `uartld`/`usbld`, or a firmware write. But "relatively low" is not "safe": the pad identity and voltage are unknown.

The case against proceeding now is stronger:

- **No pad is grounded.** T-085 found no photograph-derived UART assignment. The best shape-match is three solder-wetted pads on the `YG03A0QE40J111` edge (photo 61), whose function is **UNKNOWN**. The two-conductor red harness is almost certainly power/motor, **not serial**. There is no `TX`/`RX`/`GND` legend and no legible designator anywhere in the exhibits.
- **No electrical parameter is known.** Logic level and baud rate are **UNKNOWN**. The 3.3 V / 115200 figure belongs to an iCatch V37M sibling; importing it would be a guess with damage risk.
- **A capture may be silent for uninteresting reasons.** No output can mean no UART, wrong pad, wrong level, wrong baud, wrong framing, or a stage that does not print. The ambiguity is high.
- **A healthy boot cannot answer the recovery question.** See §7.

Observation is therefore worth **considering after** the static and electrical prerequisites, not before.

---

## 4. Activities that would need fresh owner approval

Each of these is a separate approval; approval of one does not authorize another.

1. **Opening the camera** — removing the back/cover, shields or boards, with the handling and warranty risk that entails.
2. **Attaching anything to the board** — probes, clips, soldered wires, or a connector. Soldering is a distinct, higher-risk step.
3. **Electrical measurements** — multimeter continuity, DC voltage, or resistance measurements on the board. Even "no power" continuity checks require physical access.
4. **Connecting a capture device** — logic analyzer, USB-UART adapter, oscilloscope, or isolated front end.
5. **Powering the camera in an instrumented setup** — battery or approved DC source, with the capture ground attached.
6. **Capturing boot output** — recording the device's serial or electrical behavior through power cycles.
7. **External USB enumeration tests** — connecting the camera to a host to observe enumeration. This uses the designed port but changes power/ground topology and may expose a different personality.
8. **Obtaining or using an earlier-stage artifact** — owner-supplied BootROM/first-stage/U-Boot/NAND content; any extraction into the repository needs its own approval and provenance.
9. **A NAND readback** — a separate, higher-risk physical procedure (chip-off or in-system), with its own plan and professional involvement.
10. **Any transmission or mode entry** — not proposed here, and not authorized by any document in this task.

**No approval is needed for the static check in §10**, because it reads only already-approved slices.

---

## 5. Unverified hardware assumptions

If a capture plan is discussed, these are the assumptions that must be converted into measurements first. None is currently verified.

| Assumption | Status | Consequence if wrong |
|---|---|---|
| A UART is bonded to a pad on this board | **UNKNOWN** | The capture observes nothing, or observes a peripheral signal |
| The pad in photo 61 (C2) is that UART | **UNKNOWN** | Wrong pad; possible damage if probed |
| The logic level is 3.3 V (or 1.8 V) | **UNKNOWN** — do not assume | Adapter may fail to read, load the line, or damage the pad |
| A specific pad is ground | **UNKNOWN** | Ground loop, floating measurement, or a short |
| The boot stage's baud rate is 115200 | **UNKNOWN** — sibling value only | No decode; false "no output" |
| Framing is 8N1 | **UNKNOWN** | No decode; false negative |
| The `cmd>` monitor is on UART, not USB-CDC | **UNKNOWN** | Wrong transport; the monitor may be inaccessible |
| The boot stage prints anything at all | **UNKNOWN** | Silent capture; no conclusion |
| The capture adapter is truly receive-only | **Must be measured**, not assumed | Adapter could drive the line |
| The pad is a signal, not a strap/reset/enable | **UNKNOWN** | Connecting could change the boot mode |
| The photographed unit is certainly the X half at model level | **PROVISIONAL (strong)** | Hardware statements may not transfer |
| The board can be opened and reassembled without damage | **UNKNOWN** | Cosmetic or functional damage |

---

## 6. What observation could establish

If a valid capture exists on a correctly identified pad, it could establish:

- that the device emits serial output at power-on on that pad;
- the order and rough timing of the stages that print;
- text that may name a stage, a version/build, a selector decision, a failure reason, or a prompt;
- whether the `cmd>`/`please enter command :` monitor is on that transport;
- a plausibility signal for a pre-main stage, which could then be checked against an earlier-stage artifact;
- a correlation between a printed stage and a power/behavior event (LED, current step, USB enumeration).

It could **not** establish the truth of a recovery claim by itself.

---

## 7. What it categorically could not establish

This is the most important section for the decision.

**A normal boot log cannot prove broken-main independence.** A log from a healthy camera observes the success path. It can show that a stage exists and prints before the main application. It cannot show that the same stage is entered when main validation fails, that it survives a corrupt main, that it can restore anything, or that its command interface is safe to use.

Specifically, a capture cannot establish:

- **broken-main independence** — that requires a failure-path experiment (prohibited, because it risks an unrecoverable device) or an earlier-stage artifact containing the selector;
- **persistence** — that a stage or its data survives a corrupt main;
- **restore capability** — that any write-back procedure works;
- **that a prompt is usable** — a printed prompt may be main-application code, a diagnostic shell, or a stage entered after main handoff;
- **that the pad is a debug console** — it could be a peripheral UART (the wireless module's Bluetooth host interface is UART, a known false positive);
- **that a silent capture means no recovery exists** — the stage may not print, may print only on failure, or may use another transport;
- **that a loaded destination is executable** — the capture does not resolve MMU/cache/PRRR-NMRR state;
- **H12 or H13 as CONFIRMED**.

A capture can raise or lower the **plausibility** of a pre-main stage. It cannot promote either hypothesis.

---

## 8. Material device risks

These are real, not theoretical:

- **Electrical damage** from probing an unknown-voltage pad, a probe slip, an adapter that sources current, or a ground loop.
- **ESD damage** during opening and handling.
- **Mechanical damage** to pads, flex cables, shields, connectors, the lens or the sensor.
- **Boot-state change** if a probed pad is a strap, reset or enable; the camera may enter an unexpected mode or fail to boot.
- **Camera becomes unusable** with no validated recovery path — the same gap the research is trying to close.
- **Warranty/service loss**, and possible difficulty obtaining service for an opened unit.
- **Data loss** on the card or in the camera if an unexpected mode is entered.
- **Ambiguous result**: time and risk spent for a silent or uninterpretable capture.

The risk is not limited to "the probe might slip". A receive-only tap can still load a node, bond a ground, or hold a strap. "Passive" is an intent, not a guarantee.

---

## 9. The safest reasonable alternative

In order of increasing risk:

1. **Static pin-mux / `PeriUART` consumer check (offline, no approval).** Determine whether any UART instance is actually muxed on this board's init path, which pins, and whether the command-monitor hook binds to a UART or USB-CDC. If no UART is muxed, the observation has no target and the physical question closes without touching the camera. This is the **minimum new information** and the safest next step.
2. **Package-side metadata analysis (offline, no approval).** HDR1 fields, `firstburn`, the trailer, partition/block geometry, and the overlap question between 0x76 writes and boot reads. It cannot reveal the selector, but it can bound persistence hazards and eliminate hypotheses.
3. **Earlier-stage artifact acquisition (owner-supplied, no device risk if a file exists).** A BootROM/first-stage/U-Boot image or a full NAND readback is the category that can directly answer "what selects the updater". If the owner has such an artifact, supplying it is far safer than probing. A NAND readback itself is a physical procedure with its own risk and is not "safe" by default.
4. **External, noncontact observation (low risk, different hypothesis).** USB enumeration, current signature, LED/display behavior, or higher-resolution photographs. These do not replace a UART capture, but they can inform it and carry no unknown-pad risk.

The static check is the clear first choice: it is free, offline, and can **cancel** the physical proposal.

---

## 10. One scoped recommended next action

**Run the static pin-mux / `PeriUART` consumer trace on the two approved 2.00 slices.** No new extraction, no device, no approval needed beyond reading already-approved artifacts.

**Scope:**

- find the consumer of the `PeriUART0/1/2Rx` name block (literal references → table → index → register write);
- identify any pin-mux programming that selects a UART function on a pin, with the exact register field and call site;
- identify the UART base address and console instance;
- resolve the installer of the updater's line-reader hook `[ctx+0x290]` and whether it binds to a UART or USB-CDC;
- record exact instructions, ranges, hashes, decoder/tool, and negative results with their search scope.

**Stop condition:** if no UART is muxed on this board's init path, or the only UART is a peripheral (e.g. the wireless module), record the negative and **stop before any physical proposal**. If a target is found, the next gate is a qualified electrical map — not a capture.

**Deliverable:** a short task-owned static report (path assigned by the research lead). This memo does not create that task.

---

## Recommendation

**Recommended outcome: HARDWARE IDENTIFICATION REQUIRED.**

T-085 establishes that the blocker is hardware identification, not a shortage of physical candidates. No photograph-grounded UART pad assignment exists; the best shape-match is three wetted pads of unknown function; the 2-wire harness is almost certainly power/motor, not serial; there is no `TX`/`RX`/`GND` legend or designator; and the logic level and baud rate are **UNKNOWN**. A capture attempted before an electrical map would be a fishing expedition with a real risk of driving an unknown-voltage pad.

The **static pin-mux check** is the minimum new information to gather first. It is offline, needs no approval, and may show that the observation has no target at all. Only if it finds a UART should the owner be asked to consider an electrical map; only after that map should a receive-only capture be discussed. No physical step is authorized by this memo, and a normal boot log would not prove broken-main independence in any case.

> **No physical device interaction, disassembly, probing, connection, transmission, firmware modification, or experiment is authorized by this document.**
