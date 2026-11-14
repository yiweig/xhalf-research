# T-085 — UART / serial test-interface candidates on the X half (X-HF1) main board

**Task:** T-085 (documentary hardware-evidence review only)
**Question:** which candidate UART / serial test interfaces on the main board can be *grounded* as
evidence for a hypothetical future passive early-boot observation plan?
**Date:** 2026-11-13. **No device contact, no probing, no electrical measurements, no new artifact
downloads into the repo.**
**Output scope:** this file only. Intermediate crops were made in a scratch area and deleted; every
crop used is re-derivable from the committed 1:1 renders by the rects in §9.

Grades per `AGENTS.md`: **CONFIRMED** (primary/independently reproduced, with stated scope) /
**PROVISIONAL** (plausible, best alternative named, falsifiable next check) / **UNKNOWN**.
`DETECTED` is used only for strings/signatures.

---

## 0. Bottom line (read this first)

**No candidate UART or serial test interface on the X half main board is grounded, and the blocker is
hardware identification — specifically electrical identification of unlabelled pads — not a shortage
of physical candidates.**

1. The three internal-photo exhibits contain **no textual or silkscreen identification of any test
   point, header, console, or debug interface.** Verified independently here: the PDF text layer of
   all 30 pages contains only the report header, the page number, `(NN) EUT Photo` captions, and on
   two pages `RF Module` / `RF ANT`. Zero hits for `UART|serial|console|debug|test|jtag|header|
   connector|TP<n>` (§9.1). This is a CONFIRMED negative **for the exhibits**, not for the camera.
2. No photograph shows a through-hole header, a keyed serial connector, or a pad group carrying a
   readable `TX`/`RX`/`GND` legend. The exhibits carry **no legible reference designators anywhere**
   (T-008 §5, re-used here), so no pad can be named, only located.
3. The only *wired* attachment documented on the main board is a **two-conductor red harness**
   soldered to two pads beside the NAND. Two conductors, red insulation and a moulded two-pin plug
   are **not UART-shaped**; the surviving readings are DC power/battery or motor leads (§3, C1).
4. The photographs do contain **unlabelled pad groups** whose conductor count is compatible with a
   serial tap (notably a column of three solder-wetted rectangular pads, C2). Their function is
   **UNKNOWN** and cannot be resolved at the exhibits' 300 dpi ceiling.
5. Therefore a passive-observation proposal **cannot** presently be anchored on a photograph-derived
   pad assignment. What *can* be anchored is (a) a documented, pre-existing 2-wire attachment point
   that is almost certainly **not** serial, and (b) a short list of physical locations where a serial
   tap *could* be, which must be resolved electrically before any capture is attempted.

**Practical consequence for the lead:** the cheapest next gate is **not** more photo reading. It is a
static-firmware question (does any code path actually configure a UART pin-function, and which port?)
plus, if hardware work is ever authorised, a **multimeter continuity/voltage map** with the board
powered only from its normal battery/DC source. A logic-analyser capture attempted before that map
exists is a fishing expedition with a real risk of driving an unknown-voltage pad.

---

## 1. Inputs actually used, and what each can bear

| Input | Path / ID | Used for | Limit |
|---|---|---|---|
| FCC Internal Photos Part 1 | `hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf` (FCC doc **8068450**, 12 pp., report pp. 11–22, photos 21–44) | Main-board in-situ view (photo 41), shield/chassis pages | 300 dpi as placed |
| FCC Internal Photos Part 2 | `.../Internal-Photos-Part-2-8068454.pdf` (**8068454**, 11 pp., pp. 23–33, photos 45–66) | **Primary source for every pad observation below** (photos 53, 54, 59, 60, 61) | 300 dpi as placed |
| FCC Internal Photos Part 3 | `.../Internal-Photos-Part-3-8068469.pdf` (**8068469**, 7 pp., pp. 34–40, photos 67–80) | Sub-boards, sensor, battery — no main-board pads | 300 dpi |
| Committed 1:1 renders | `research/icatch/pages/p{1,2}-pNN-f{0,1}.png` (+ `.json` sidecars) | The only images I read pads/markings from | Tile-reassembled JPEG strips, 1564×1168 (Parts 1–2) |
| Photo inspection ledger | `research/icatch/photo-inspection.md` (T-008), `research/icatch/measurement-notes.md` | Page/photo mapping, scale calibration (152 px/cm in Part 2 p. 5), explicit unreadable list | T-008's own scope caveats inherited |
| Marking ledger | `findings/confirmed.md` item 8 (T-008, validated T-010) | `V50A` marking, board topology, DRAM/NAND/wireless positions | Frozen historical ledger; quoted, not edited |
| Baseline | `hardware/fcc-notes.md` | Supplied component candidates; §6 "investigate available debug interfaces" | Not edited; corrections proposed in §7 |
| Firmware (read-only) | `firmware/original/2.00/FPUPDATE.DAT` (`3c1c6629…755d68`) | UART string offsets and stage attribution (§4) | Strings only — establishes nothing about pads |
| Sibling-family evidence | `research/protocol/external-v50-family-boot-evidence.md` S1/S2, `research/protocol/T-065-host-ingress-evidence.md` S16 | Family conventions, **leads only** (§5) | Different SoCs and different boards |

**Hashes re-verified in this session** (`shasum -a 256`, §9.2): all three PDFs match
`hardware/fcc-notes.md` §2 and `findings/confirmed.md` items 7–8, so the bytes I inspected are the
bytes the ledger describes.

**Model-level caveat, inherited verbatim from item 8:** the photographed unit is confirmed to be a
Fujifilm camera whose lens and battery match the X half, but **no page shows `W2Z-02100008`,
`FF240003` or `X-HF1`**. Every hardware statement below is therefore a statement about *the
photographed unit*; read as an X-half statement it is **PROVISIONAL (strong)**.

---

## 2. Candidate table

Coordinates are pixel rects in the named 1:1 render, origin top-left, `x0,y0 → x1,y1` (rects in §9.3).

| # | Candidate (physical feature) | Direct visual evidence | Source (doc / PDF p. / photo / render / rect) | UART-shaped? | Confidence in the **observation** | Confidence in a **serial interpretation** | Probing needed to go further? |
|---|---|---|---|---|---|---|---|
| **C1** | **Two-conductor red harness soldered to two pads** beside the NAND, side B; other end is a moulded black 2-pin plug | Two solder blobs on two pads, one red wire each, rising into a black moulded sleeve/plug | Part 2, PDF p. 5, **photo 54** (`p2-p05-f1.png`, rect R1); Part 2, PDF p. 8, **photo 59** (`p2-p08-f0.png`, bottom-left); in situ Part 1, PDF p. 11, **photo 41** (`p1-p11-f0.png`, rect R5) | **No** — 2 conductors, red insulation, moulded plug | **CONFIRMED** (pads + wires + plug visible in three photographs) | **Not supported.** Best readings: DC power / battery lead, or film-advance motor lead | **Yes.** Continuity/voltage map would settle power vs. motor in minutes |
| **C2** | **Column of three large solder-wetted rectangular pads** on a board edge carrying the `YG03A0QE40J111` silkscreen | Three mask-opening pads, each with visible solder, in a vertical column, traces entering each | Part 2, PDF p. 9, **photo 61** (`p2-p09-f0.png`, rect R2) | **Compatible, not established** (3 conductors) | **CONFIRMED** (three pads, solder present, no component fitted) | **UNKNOWN** | **Yes** — the best physical candidate, and it needs electrical ID |
| **C3** | **Column of four small solder-wetted pads** along the bottom-left board edge of side B, next to a copper mounting boss | Four bright pads, ≈0.8×1.0 mm at ≈1.4 mm pitch (mat calibration 152 px/cm) | Part 2, PDF p. 5, **photo 54** (`p2-p05-f1.png`, rect R3) | **Weak** — equally consistent with two unpopulated 2-terminal components | **CONFIRMED** (four bright pads) | **UNKNOWN**; component-footprint reading survives | **Yes**, and cheaper: a higher-resolution photo may separate "pads" from "footprints" |
| **C4** | **Two unpopulated 2-pad footprints** immediately adjacent to C1 (two bright oval pads above the soldered pads; two small rectangular pads below) | Four bare mask openings, no component, no solder | Part 2 p. 5 photo 54 (rect R1); Part 2 p. 8 photo 59 (same cluster, higher magnification) | **No** — 2 pads each | **CONFIRMED** (footprints exist, unpopulated) | **Not supported** | Yes, but low value |
| **C5** | **Board-to-board / flex connectors** (long fine-pitch dual row on the left edge; two wide FFC sockets on the bottom edge of side B; more on side A) | Long dual-row receptacle ≈60 contacts; wide FFC/FPC sockets | Part 2 photo 54 (rect R4 region); Part 2 photo 53 for the side-A sockets | **Not test pads.** A UART *could* be routed through them — unfalsifiable from photos | **CONFIRMED** (connectors present) | **UNKNOWN**, and untestable photographically | Yes (a 60-way pin-out is not a probing-first task) |
| **C6** | **USB-C receptacle** (the only external digital port) | Metal shell visible on side A; edge views in photos 55/56 | Part 2 PDF p. 5 **photo 53** (`p2-p05-f0.png`); Part 2 p. 6 photos 55/56 | Not a pad question | **CONFIRMED** (receptacle present) | **UNKNOWN** whether any serial/monitor channel is carried (firmware monitor transport unresolved — T-072 §2.3) | **No probing needed** — enumeration is observable externally |
| **C7** (negative) | **No labelled debug header / no `TP`/`TX`/`RX`/`UART` silkscreen anywhere in the exhibits** | Text layer: 4 unique line patterns only (§9.1); no designators legible (T-008 §5) | All three PDFs, all 30 pages | — | **CONFIRMED negative *for the exhibits*** | — | A new teardown photo set could overturn it |
| C8 (context) | **Shutter/sub-board pad row** — ≈8–10 small gold pads in a row on the shutter PCB | Row of parallel pads, no component | Part 1, PDF p. 5, **photo 29** (`p1-p05-f0.png`); board silkscreen `PCB SHUTTER BD 2LM-J3 (V1.0)` | — | CONFIRMED (pads exist) | **Not the main board** — recorded only so it is not mistaken for SoC debug pads | n/a for this question |

**Not found in any exhibit:** JTAG/SWD header, pogo-pin array with a locating frame, keyed 3/4-pin
serial connector, or any silkscreen legend resembling `TX`/`RX`/`GND`/`DBG`/`CON`.

---

## 3. Per-candidate detail

### C1 — the soldered two-conductor red harness (*the only wired attachment documented*)

**What is literally visible.** On the component side of the main board, immediately beside the NAND
(`TC58NVG2S0H`) and roughly 2 cm from the SoC package edge, two pads carry hand/reflow solder with a
wire rising from each. Both wires are **red**; they converge into a **black moulded sleeve/plug**
about 4 mm long that rests on the cutting mat in photo 54. Directly above the soldered pads sit **two
bare oval pads** (no solder, no component) and below them **two small bare rectangular pads** (C4).

**In situ (photo 41):** the same pair leaves the board at its left edge, runs down past the NAND,
loops around a black plastic boss, and terminates in a small **black two-pin connector body** that is
captured between the board and the adjacent housing.

**Evidence for a UART reading:** essentially none. A UART tap needs TX, RX and a common ground — at
minimum three conductors — and a debug tap is normally a pad row or a keyed header, not a moulded
two-pin plug on a red harness.

**Alternative explanations, and why they dominate:**

| Reading | Fits 2 conductors + red insulation + moulded plug? | Corroboration | Problem |
|---|---|---|---|
| Battery / DC power lead to the main board | Yes — the canonical form | A 2-pin moulded plug is the normal battery-lead termination; harness is present in the *disassembled-for-photos* state | **No photograph shows the battery contacts or the harness's far end**; the plug's destination is not visible |
| Film-advance **motor** lead | Yes — DC motor, 2 wires | The harness runs directly past the motor/chassis region in photo 41; the camera has a motor-driven film-advance lever (Part 3 photos 71–72, 77–78) | Same missing far-end evidence |
| Lab/fixture power leads soldered by the test house | Yes | Solder is visibly hand-applied and the plug lies loose on the mat | Would be a *modification*, so it cannot describe the production board |

(The X half is battery-powered — `FUJIFILM NP-W126S`, Part 3 photo 79 — so a 2-conductor board harness
is expected regardless of which of the above is true.)

**Confidence.** Observation **CONFIRMED** (three photographs). "It is the battery/power lead" →
**PROVISIONAL**. "It is serial" → **not supported**; I found no photograph that supports it.

**Missing information that would settle it:** the far end of the harness (which assembly it plugs
into); continuity from each pad to the battery contact springs or to the motor terminals; the board's
DC input net.

**Would probing be required?** Yes, and it is the cheapest electrical check in this whole report: two
continuity measurements against the battery contacts and the motor terminals. **No power needs to be
applied.**

### C2 — three solder-wetted pads on the `YG03A0QE40J111` edge (the best *shape* match)

**What is literally visible (photo 61, Part 2 p. 9, figure 0).** A board-edge region with orange
silkscreen reading (bottom-to-top) `…E40J111` — part of the `YG03A0QE40J111` string transcribed in
T-008 for the main board. Along the edge, **three** rectangular mask openings, each with clearly
wetted, slightly domed solder, arranged in a column: two square-ish and one rounded at the bottom.
Thin traces enter each pad from the board interior. No component is fitted, no legend, no designator.
Also in this frame: a `207 / 440`-marked SOT-23 and a row of small vias.

**Evidence for a UART reading.** Three solder-wetted pads in a row is the *physical shape* a
production serial tap most often takes on consumer boards (VCC/TX/RX or TX/RX/GND), and the pads
carry solder — i.e. something was attached here at some point (production test, or rework). That is
the entire case.

**Alternatives that survive equally well:** a 3-wire solder tab for a shielded cable; a 3-pad
battery/switch/LED connection; a 3-pad antenna or ground tab; a footprint for an unpopulated
3-terminal part; and simply three unrelated vias/pads that happen to align. **The photographs cannot
discriminate these.**

**Localisation limit (state plainly).** I could **not** register photo 61 to photo 54: the exhibits
provide no designators, no board-wide fiducial reference, and the two macro views are taken from
different angles/distances. So the honest statement is *"three solder-wetted pads on the edge bearing
the `YG03A0QE40J111` silkscreen"*, **not** "three pads 15 mm from the SoC".

**Confidence.** Observation **CONFIRMED** (pads, solder, count, silkscreen context). Serial
interpretation **UNKNOWN** — not PROVISIONAL, because I have no positive evidence beyond pad count.

**Missing information:** pad-to-pad voltages at power-on; whether any pad sits at a steady 1.8 V/3.3 V
(pull-up) with activity on another; continuity to the SoC's UART balls (needs a ball map); a
higher-resolution, registered photo with a scale.

**Would probing be required?** Yes. A passive capture could only follow an electrical map.

### C3 — four small solder-wetted pads at the bottom-left edge of side B

Four bright pads in a column, measured against the calibrated mat (152 px/cm for Part 2 p. 5):
≈0.8 × 1.0 mm each at ≈1.4 mm pitch (±8 %, T-008 error budget).

**Honest ambiguity:** at that size and pitch the group is *equally* consistent with **two unpopulated
2-terminal passive footprints** (e.g. 0603/0805 lands) as with a 4-pad solder-tab row. I could not
resolve which, and I did not have enough evidence to prefer either. Recorded because a future reader
would otherwise read four pads as "VCC/TX/RX/GND".

**Confidence.** Observation **CONFIRMED**; interpretation **UNKNOWN**. **Probing required:** yes,
but a better photograph is cheaper and may resolve it.

### C4 — the unpopulated 2-pad footprints beside C1

Two bare oval pads above the soldered pads, and two small bare rectangular pads below. No solder, no
component. Two-pad footprints are the most common thing on any PCB; there is **no** basis to call
these serial. Included for completeness because they sit inside the same cluster and a future reader
will see them.

### C5 — the inter-board connectors

A long fine-pitch dual-row receptacle on the left edge of side B (≈60 contacts) and two wide FPC
sockets on its bottom edge; side A carries the USB-C, an SD socket and further FPC sockets.

These are the camera's internal buses (sensor/shutter/display/SD). A UART could in principle be
routed through one of them, and that possibility is **not falsifiable from the photographs** — which
is exactly why "there is no UART on this board" is a claim I do not make.

### C6 — USB-C (the only externally observable channel; no probing needed)

The receptacle is confirmed on side A. What matters for a *passive observation* plan is that USB
enumeration is observable from outside the camera with **zero** soldering, zero probing and zero risk
to unknown pads. The firmware does contain a command monitor whose **transport is explicitly
unresolved** — `research/disassembly/T-072-sd-loader-trace.md` §2.3:

> `0x40009944` reads characters through a hook at `[ctx+0x290]` … **The transport (UART vs USB-CDC) is
> UNKNOWN**: the hook is installed elsewhere. The strings `PeriUART0/1/2Rx`, `please enter
> command :`, `cmd>` are consistent with a UART monitor but are **DETECTED** only.

I therefore list USB enumeration as an observation channel that is *available today without any
hardware identification*, and explicitly **not** as a UART pad. It tests a different hypothesis
(does the boot stage expose a USB endpoint before the main application?) than a UART tap does.

### C7 — the negative result, stated with its scope

Within the **three owner-supplied internal-photo exhibits only**: there is no annotation, caption,
silkscreen string or legible marking that names a test point, header, console or debug interface.
This is stronger than T-008's "no designators legible" because it is a *text-layer* result, not a
visual-reading result, so it does not depend on image resolution.

It does **not** mean the camera has no serial interface. It means the exhibits cannot name one.

---

## 4. Firmware-side context (explicitly **not** pad evidence)

These facts are about the software in the owner's image, not about copper. They are recorded because
they are what a passive capture would be *looking for*, and because they set the only defensible
expectations for baud/voltage — none of which is established for this board.

Verified in this session against `firmware/original/2.00/FPUPDATE.DAT`
(`3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`), absolute container offsets,
`[start,end)` end-exclusive, stage ranges as in `findings/confirmed.md` item 12
(A updater `[0x200,0xA2C00)`, B main app `[0x8FE3D20,0x9E1C120)`):

| String | Absolute range | Stage | Comment |
|---|---|---|---|
| `PeriUART0Rx` | `[0x9BBE6,0x9BBF1)` | A (updater) | Immediately followed by `PeriUART1Rx`, `PeriUART2Rx` in the same string block, next to `hal_flash/hal_peripheral_irq.c`, `HAL_SDIO_IDLE`, `UART%d Buf overflow` |
| `PeriUART0Rx` (2nd copy) | `[0x9ACFE2C,0x9ACFE37)` | B (main app), file-rel `0xAEC10C` | Same three-name block beside `halSdioDataIdleWait` |
| `hal_peripheral_uart` | `[0x9BFE3,0x9BFF6)` (A), `[0x9AD0B6A,0x9AD0B7D)` (B) | both | File/component name |
| `please enter command :` | `[0x922F5,…)` | A | Monitor prompt (T-072) |
| `uartfw` | `[0x92EF6,…)` etc. (A); `[0x9B32A86,…)` etc. (B) | both | Shell command name; `uartfw <file> <addr>` handler analysis is T-031/T-033 |
| `115200` | `[0x9ABE2EC,0x9ABE2F2)` (B), file-rel `0xADA5CC` | B | The `115200` inside `console=ttyS0,115200` (VA `0x40ADA5BE` per T-018/T-019) |

**What this does and does not establish.**

* It establishes that the platform software knows about **three UART receive pin-functions**
  (`PeriUART0/1/2Rx`) and contains a command monitor plus a shell verb named `uartfw`. The names look
  like *pin-mux function identifiers*, not UART instance numbers.
* It does **not** establish which instance the console uses, which pins are muxed to a UART on this
  board, whether any UART is bonded to a pad, the logic level, or the monitor's baud rate.
  `console=ttyS0,115200` is a **Linux** boot argument (item 18's ATAG path); it says nothing about
  what the boot ROM or the updater prints, or at what rate.
* Repository-wide there is **no** pin-mux, GPIO or pad-mapping analysis: the string table exists, but
  the *consumers* that would name a pin have not been traced (grep for `pinmux|pin mux|GPIO` across
  `research/` and `findings/` returns nothing).

**This is the single highest-value static follow-up** (§8, item 1) and it does not need the camera.

---

## 5. Family / sibling conventions — leads only, with applicability caveats

None of the following is X half evidence. They are recorded because they are the only public
documentation of *iCatch-family* serial conventions, and because they set the shape of a hypothesis
that a future electrical map would test.

| Source | Device / SoC | What it claims | Applicability to this board |
|---|---|---|---|
| `research/protocol/external-v50-family-boot-evidence.md` S2 (kitor.eu, Lenovo ThinkSmart Cam unbrick) — https://blog.kitor.eu/lenovo-thinksmart-cam-unbricking-after-a-failed-firmare-upda | iCatchtek **V37M** | A serial boot log captured at **3.3 V, 115200 8N1** (`3VSPI`, `c212c2`, `FW1 incomplete` … `Entering SP-Boot`); an `SPBoot>` command set incl. `uartld <addr>`; an ISP testpad found *next to the UART* that forces USB ISP | **Different SoC, different board.** Establishes that *an* iCatch part prints a boot banner on *a* UART at 3.3 V/115200 — **not** that V50A does, not the level, not the pads |
| `research/protocol/T-065-host-ingress-evidence.md` S16 (Wasintek, "G1 Camera Module Control S", iCatch **V39M**) — https://www.wasintek.com/en/h-nd-269.html | iCatch **V39M** | A documented UART control protocol (`aa 05 …` frames) for a camera *module* built on an iCatch part | Module-level control protocol, not a main-board debug tap. **Lead only** |
| `research/icatch/T-064-early-boot-recovery.md` S11 (DiCam 850 stage-0 note) — https://raw.githubusercontent.com/TypeGuja/dicam850-mod/main/STAGE0.md | DiCam 850 HW4.0 | Reports a `cmd>` shell with `mo dump`/`spirreg`/DRAM read-write on `PeriUART0/1/2Rx` at 115200 8N1; does **not** say whether the shell lives in the bootloader or the app | Same string family as our image — consistent with shared SDK code, **not** proof of behaviour |

**Manufacturer documentation check (negative, with reason).** The only manufacturer-adjacent V50
document in this repository's evidence base is the iCatch **V50M** product brief
(`https://download.s21i.co99.net/7952334/0/0/ABUIABA9GAAg_Lih9AUo2In95wQ.pdf?f=`, cited in
`research/icatch/hardware-evidence.md` §3.3). I fetched one copy for inspection only
(SHA-256 `e2b53c90f92d49f4ec2b40ab14abd017fd9a08ddf153a7e6308e9ce3d4ef47ba`, 1,622,383 B; **not** added
to the repo) and found it is an **image-only PDF**: 406 `DCTDecode` images, no usable text layer, and
zero literal occurrences of `UART`, `uart`, `Serial`, `serial`, `JTAG`, `GPIO`, `115200` anywhere in
the file. It is a marketing brief for a **different variant** (V50M, in-package DRAM — excluded for
this board by the two external DDR3L packages, item 8). It therefore **cannot** ground a UART pin
convention, and the real datasheet/ball-map portal (`https://dsdoc.icatchtek.com/`) remains
account-gated (T-002 §3.3). **No manufacturer document consulted establishes UART pins, test pads or a
debug port for any V50 part.**

---

## 6. Distinguishing "chip has the capability" from "camera uses it"

Kept explicit, because conflating them is the main failure mode here:

| Statement | Grade | Basis |
|---|---|---|
| The V50-class SoC **has** UART peripherals (≥3 RX pin-functions named) | **CONFIRMED for the software**; capability inferred for silicon | String table in both stages (§4) |
| The camera's **Linux** component is configured with `console=ttyS0,115200` | **CONFIRMED** (bytes present) | Item 18, T-019; offset re-verified here |
| **A UART is bonded to a pad on this board** | **UNKNOWN** | No photo, no schematic, no pin-mux trace |
| **Which** UART port / which pins | **UNKNOWN** | No pin-mux analysis exists |
| **Baud rate** of any boot-stage output | **UNKNOWN** | 115200 is a Linux cmdline value and a sibling-device observation |
| **Logic level** (1.8 V vs 3.3 V) | **UNKNOWN — do not assume 3.3 V** | The only 3.3 V datum is a V37M sibling; driving a 1.8 V pad with a 3.3 V adapter is a real damage risk |
| A serial tap is **reachable in the assembled camera** | **UNKNOWN** | C1/C2's pads sit on board faces the chassis covers |

---

## 7. Contradictions and proposed corrections to `hardware/fcc-notes.md` (for coordinator review — file not edited)

1. **§4 "Other Observed Assemblies" omits a documented feature.** Proposed addition: *"The photographed
   main board carries a hand-soldered two-conductor red harness on two pads beside the NAND (Part 2
   p. 5 photo 54; Part 1 p. 11 photo 41 in situ, where its far end is a moulded two-pin plug). Its
   function is not established; two conductors make a serial reading unsupported. Any future teardown
   photo set should capture both ends of this harness."* Evidence: §3, C1.
2. **§6 "Investigate available debug interfaces"** — proposed annotation: *"The three internal-photo
   exhibits contain no annotation or silkscreen naming any test point, header or console (text-layer
   verification: 4 unique line patterns across 30 pages). Public identification of a debug interface
   must therefore come from electrical work, a service manual, or the confidential schematics — not
   from these exhibits."* Evidence: §9.1.
3. **§3.4 wireless row** — no change needed for this task, but a trap for future readers: the AP6256's
   **Bluetooth** host interface is UART (`hardware/fcc-notes.md` §3.4). That is a UART *to the
   wireless module*, not a boot/debug console. A `PeriUARTn` trace that lands on the module would be a
   false positive for a debug port. No photo or firmware evidence in this repository connects any
   `PeriUARTn` to the module.
4. **No contradiction found** with `findings/confirmed.md` item 8: my pad observations are consistent
   with T-008/T-010's board topology (NAND/DRAM/SoC cluster, side A vs side B). I add detail
   (soldered harness, C2–C4 pads) that T-008 did not record, without changing any of its markings.

---

## 8. Missing evidence, ranked by decision value

1. **Static: does any code path configure a `PeriUART*` pin function, and for which port?**
   *What to do:* find the data structure that consumes the `PeriUART0Rx/1Rx/2Rx` names (a pin-function
   name table is the obvious candidate) and any setter that programs a pin-mux register from it; then
   look for the UART base addresses and the console instance. *Cost:* one bounded REA/static session
   on the already-extracted, approved slices. *Why first:* it is the only route that could narrow the
   candidate set **without touching the camera**, and a negative result ("no UART pin is ever muxed
   on this board's init path") would be extremely informative. *Blind spots to state:* consumers may
   live in the unanalysed boot ROM, and register writes may be table-driven.
2. **Electrical map of C2 and C1 (needs owner approval; no firmware change).**
   *What to do:* with the board powered only from its normal battery/DC source, measure each pad
   against a known ground: DC level (0 V / 1.8 V / 3.3 V) and idle-high behaviour; continuity from
   C1's pads to the battery contacts and the motor terminals. *Cost:* minutes with a multimeter.
   *Why:* it converts C1 from "probably power" to known, and C2 from "3 pads" to "3 pads at these DC
   levels" — the minimum needed before anyone attaches an analyser.
3. **A registered, higher-resolution photo set of the main board** (both sides, one IC/pad group per
   frame, with a scale and a board-wide fiducial). *Why:* the exhibits' 300 dpi ceiling is what makes
   C2/C3 unresolvable and what prevents registering photo 61 to photo 54. The owner has the camera;
   this is the cheapest evidence upgrade available and needs no electrical work.
4. **Public FCC exhibits not yet examined that could show cabling** — Test Setup Photos RF
   (`8068442`, `8068470`) and SAR (`8068471`), plus the Antenna Specification (`8068496`). *Why:*
   lab set-up photos sometimes show a UART/USB lead attached to the EUT; a documented lead would be
   the only *documentary* route to a pad identity. *Status here:* **not retrieved** — this review was
   scoped to existing repository artifacts, so this is a proposal, not a finding. Schematics, block
   diagram, operational description and software-security exhibits are **long-term confidential**
   (T-002 §1.3) and should be treated as permanently unavailable.
5. **iCatch V50 ball map / datasheet** (`https://dsdoc.icatchtek.com/`, account-gated) or an X-ray of
   the SoC ball field. *Why:* without it, "pad → UART ball" cannot be established even electrically;
   continuity to a ball only means something if the ball's function is known.
6. **Service-manual or board-view drawing for `YG03A0QE40J111`.** *Status:* none found publicly; no
   repository or web source names this PCB part number.

---

## 9. Reproduction

### 9.1 Text-layer check (independent of image resolution)

```bash
for f in hardware/fcc-filings/*.pdf; do python3 research/icatch/scripts/pdftext.py "$f"; done \
  > /tmp/t085-textlayer.txt
wc -l /tmp/t085-textlayer.txt                                     # -> 154 lines
sed 's/Page: [0-9]* of 40/Page: NN of 40/; s/([0-9]*) EUT Photo/(NN) EUT Photo/' \
  /tmp/t085-textlayer.txt | sort -u                               # -> 4 patterns + "RF ANT" + "RF Module"
grep -inE "uart|serial|console|debug|test|jtag|header|connector|TP[0-9]" /tmp/t085-textlayer.txt
#   -> 0 hits
```

### 9.2 Input integrity

```bash
shasum -a 256 hardware/fcc-filings/*.pdf
# 3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257  Part 1 (5,681,481 B)
# 4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac  Part 2 (5,734,684 B)
# 79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee  Part 3 (3,171,540 B)
```

Firmware strings (§4), read-only, no extraction:

```bash
f=firmware/original/2.00/FPUPDATE.DAT
for m in PeriUART hal_peripheral_uart "err uart#" "please enter command" uartfw 115200; do
  echo "== $m"; LC_ALL=C grep -a -b -o -- "$m" "$f" | head -8; done
```

### 9.3 Crops used (all from committed 1:1 renders; stdlib tool, no new dependency)

```bash
python3 research/icatch/scripts/measure.py crop <render> <out.png> <x0> <y0> <x1> <y1>
```

| Rect | Render | x0,y0 → x1,y1 | Shows | Viewing aid used |
|---|---|---|---|---|
| R1 | `research/icatch/pages/p2-p05-f1.png` (Part 2 p. 5, photo 54) | 990,20 → 1290,480 | C1 soldered pads + 2-wire red harness + black plug; the two bare oval pads | 3× `sips` (interpolation only) |
| R1b | same | 1040,290 → 1220,450 | C1/C4 cluster at native resolution | 4× |
| R2 | `research/icatch/pages/p2-p09-f0.png` (Part 2 p. 9, photo 61) | 1040,0 → 1300,320 | C2 three solder-wetted pads, `…E40J111` silkscreen | 3× |
| R2b | same | 1000,0 → 1300,620 | C2 in context (SOT-23 `207/440`, vias) | 1.5× |
| R3 | `research/icatch/pages/p2-p05-f1.png` | 330,660 → 560,900 | C3 four small pads at the bottom-left edge, copper boss, FPC sockets | 3× |
| R4 | `research/icatch/pages/p2-p05-f1.png` | 320,90 → 800,520 | C5 long dual-row connector, mounting boss, passives (no pad group) | 2× |
| R5 | `research/icatch/pages/p1-p11-f0.png` (Part 1 p. 11, photo 41) | 290,300 → 580,580 | C1 in situ: harness from pads → black 2-pin plug at the housing | 4× |
| — | `research/icatch/pages/p2-p08-f0.png` (Part 2 p. 8, photo 59) | full frame | C1 cluster at the highest magnification available; SoC/NAND/DRAM context | none |

**Scale calibration:** Part 2 p. 5 = **152 px/cm** (mat pitch 147–155 px,
`research/icatch/measurement-notes.md`); all absolute dimensions carry ±8 %.

---

## 10. Limits of this review (what would make me wrong)

* **Resolution.** The exhibits are 300 dpi as placed; that is their entire information content. Any pad
  smaller than ~0.5 mm, and any silkscreen legend shorter than ~1 mm, is at or below the noise floor.
  A `TX`/`RX` legend **could exist on the board and be invisible here** — the most likely way this
  report's negative is wrong.
* **Registration.** I could not register photo 61 (C2) to photo 54 (whole board). Statements about
  C2's *position* relative to the SoC are therefore absent by design.
* **No through-hole / no header was found — but absence of observation is not absence.** I examined
  every board-level and macro frame of the main board (Part 2 photos 53, 54, 59, 60, 61, 62; Part 1
  photos 23, 24, 41) and did not re-triage the assembly-only pages, because T-008 already established
  they contain no IC markings and cannot contain a *labelled* header.
* **Model-level link** is PROVISIONAL (strong) per item 8; every "this board" statement inherits it.
* **No electrical claim is made.** I measured nothing; no voltage, pin assignment, pad function or
  baud rate in this document is a measurement.
* **Firmware strings are not pads.** §4 is context, not evidence of copper — restated because it is
  the easiest mistake for the next reader to make.
