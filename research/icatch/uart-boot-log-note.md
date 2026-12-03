# UART boot-log note — X half (X-HF1)

**Status:** decision-support note, prepared read-only on 2026-12-03. **It authorizes no hardware work.**
**Filing note:** written to `research/icatch/` because this agent's edit permission is limited to that
tree; the lead's assigned destination is `research/hardware/uart-boot-log-note.md`.
**Scope:** if the owner ever separately decides to observe the boot UART: which pads are the
candidates, what voltage/baud to expect, and what to look for in the log.
**Inputs:** the three hash-pinned FCC internal-photo PDFs (`hardware/fcc-filings/`), the committed
1:1 page renders (`research/icatch/pages/`), and repository reports: T-085, T-086, T-087, T-088,
T-091, T-296, T-297, T-298, T-018. `hardware/fcc-notes.md` was read, not edited.
**Grades:** CONFIRMED (observation reproducible from a named artifact) / PROVISIONAL (reasoned but
depends on an unheld value) / UNKNOWN. "DETECTED" is used only for strings.

## 0. Bottom line

| # | Finding | Grade |
|---|---|---|
| 1 | **No pad on this board is identified as a UART.** The best shape match is **C2**, three solder-wetted pads on the board edge bearing the `YG03A0QE40J111` silkscreen (FCC doc **8068454**, Part 2, PDF p. 9, **photo 61**). The pads are CONFIRMED; "these are TX/RX/GND" is **UNKNOWN**. | observation CONFIRMED; function UNKNOWN |
| 2 | **No silkscreen or legend names a test point, header, console or debug port** in any of the 30 exhibit pages (text layer: 154 lines, 4 unique patterns, zero hits for UART/serial/console/debug/test/jtag/header/connector/TP). No through-hole header is visible in any main-board frame (T-085 §3, §10; photo 54 re-inspected). | CONFIRMED (scoped to the exhibits) |
| 3 | **Voltage: UNKNOWN — no datasheet value exists in the public record.** No iCatch V50A datasheet is public; the V50M product brief is image-only and states no UART/IO voltage. The only 3.3 V datum is an iCatch **V37M** sibling — a different SoC and board. Do not assume 1.8 V or 3.3 V. | UNKNOWN |
| 4 | **Baud: 115200 is the first hypothesis, not a measurement.** Both startup paths request it (`uartInit(0, 0x1C200, 0, 0)`) and the Linux cmdline says `console=ttyS0,115200`; the actual divisor is computed from a runtime clock read, and 8N1 is unproven for the first stage. | requested 115200 CONFIRMED; wire rate UNKNOWN |
| 5 | **What to look for:** pre-APP first-stage prints (`sysAppInit`, DRAM-param lines, `skip load FW`, NAND RSV validation text), the monitor banner (`* Press 'Enter' to continue *`) and `cmd>` prompt, card-path text (`card file …`, `reboot`, Card-ISP banner) — and, before all of them, any boot-ROM banner, which no held byte can predict. | see §3 |

**The one interpretive rule:** a `cmd>` prompt means the first stage's boot attempt **returned**;
the monitor is created on every returning path (T-297 §1.1/§4.1). It is not a pre-boot selector and
no key combination pre-empts a successful boot (T-297 §4.1). A successful boot therefore should
**not** show a prompt.

---

## 1. Pad candidates (only what the FCC photographs show)

Model-level caveat inherited from T-085 §1: the photographed unit is a Fujifilm camera whose lens
and battery match the X half, but no page shows `W2Z-02100008`, `FF240003` or `X-HF1`. Every
statement below is about *the photographed unit*; read as an X-half statement it is **PROVISIONAL
(strong)**. The SoC marking is not legible in these exhibits either, so the "iCatch V50A" identity
does not enter any pad claim.

| ID | Feature observed | Direct visual evidence (verified this session) | Source: doc / PDF p. / photo / render / rect | Serial interpretation | Confidence |
|---|---|---|---|---|---|
| **C2** | **Column of three large solder-wetted rectangular pads** (two square-ish, one rounded) at a board edge, traces entering each, no component fitted | Three mask openings with domed solder; orange silkscreen `YG03A0QE40J111` runs along the same edge; a `207/440` SOT-23 and a via field sit nearby | Part 2 (**8068454**), PDF **p. 9** (report p. 29), **photo 61**; render `research/icatch/pages/p2-p09-f0.png`, rect `1040,0 → 1300,320` (T-085 §9.3) | **Compatible, not established.** Three conductors is the right *count* for TX/RX/GND (or VCC/TX/RX). Alternatives survive: 3-wire cable tab, battery/switch/LED, antenna/ground tab, an unpopulated 3-terminal part | observation **CONFIRMED**; function **UNKNOWN** |
| **C3** | **Four small bright pads in a column** at the bottom-left board edge, beside a copper mounting boss and an FFC socket | Four mask openings; the top one is elongated (pill-shaped), the lower three square-ish; no component, no solder blob | Part 2 (**8068454**), PDF **p. 5** (report p. 27), **photo 54**; render `p2-p05-f1.png`, rect `330,660 → 560,900` (T-085 §9.3) | **Weak / UNKNOWN.** Equally consistent with **two unpopulated 2-terminal footprints** (0603/0805 lands) as with a 4-pad row. I did not resolve which | observation **CONFIRMED**; interpretation **UNKNOWN** |
| **C1** | **Two solder-wetted pads with a red two-conductor harness**, other end a moulded black 2-pin plug; two bare oval pads directly above, two bare small pads below (C4) | Solder blobs on the lower pair, one red wire each, wires loop into a black moulded sleeve; two bare oval pads above them | Part 2, PDF **p. 5**, **photo 54** (rect `990,20 → 1290,480`); Part 2, PDF **p. 8**, **photo 59** (`p2-p08-f0.png`); in situ Part 1 (**8068450**) PDF **p. 11**, **photo 41** (`p1-p11-f0.png`, rect `290,300 → 580,580`) | **Not supported.** Two conductors, red insulation and a moulded plug are not UART-shaped; best readings are DC power/battery or film-advance motor | observation **CONFIRMED**; "serial" **not supported** |
| **C4** | Two unpopulated 2-pad footprints adjacent to C1 | Four bare mask openings, no solder, no part | Part 2 p. 5 photo 54; Part 2 p. 8 photo 59 | Not supported — two-pad footprints are generic | observation CONFIRMED |
| **C5** | Inter-board / flex connectors: long fine-pitch dual-row receptacle (≈60 contacts) on one edge; two wide FFC sockets on another | Connector bodies and contact rows clearly visible | Part 2 p. 5 photo 54; Part 2 p. 6 photos 55/56 for side A | A UART could be routed through one; **not falsifiable photographically**. Not a test pad | connectors CONFIRMED; function UNKNOWN |
| **C6** | USB-C receptacle (the only external digital port) | Metal shell visible on side A | Part 2 p. 5 photo 53; photos 55/56 | Firmware proves the updater monitor is **not** USB (T-088 §3 E1–E15; T-091 §2.5), so USB-C is an *adjacent* observation channel, not this console | receptacle CONFIRMED |
| **C7** | **No labelled header / no `TP`/`TX`/`RX`/`UART`/`DBG` silkscreen anywhere**; **no 3- or 4-pad group at the SoC's edge** in the whole-board frame | Text layer of all 30 pages contains only report header, page number and `(NN) EUT Photo` captions (plus `RF Module`/`RF ANT` on two pages); the SoC is surrounded by passives/vias only; the side-A macro frames likewise show no pad row (T-085 §2) | all three PDFs; T-085 §9.1 re-run this session (below) | — | **CONFIRMED negative for the exhibits**; a new teardown photo set could overturn it |

**What the photographs cannot do (state plainly).** (a) They carry no legible reference designators,
so no pad can be *named*, only located. (b) Photo 61 (C2) could not be registered to photo 54 (the
whole-board view): different angle/distance and no shared fiducial. "C2 is near the SoC" is therefore
**not** a statement this evidence supports. (c) The exhibits are 300 dpi as placed; pads below
~0.5 mm and legends below ~1 mm are at the noise floor — a `TX`/`RX` legend could exist on the board
and be invisible here. (d) Absence of a photographed header is not absence of a debug port: a buried
pad, a pad under a shield, or a channel carried in C5 remains possible.

**Provenance verified this session.** PDF SHA-256 re-checked against `hardware/fcc-notes.md` §2:
Part 1 `3eaa871c…d257`, Part 2 `4cc17d82…371ac`, Part 3 `79097cd2…dcfee`. Text-layer re-run over all
three PDFs produced 154 lines, zero `uart|serial|console|debug|test|jtag|header|connector|TP<n>`
hits. Crops used for the inspection are re-derivable with
`research/icatch/scripts/measure.py crop` and the rects above; no new image artifact is committed.

---

## 2. Expected voltage and baud

### 2.1 Voltage — **UNKNOWN**; no datasheet value can be cited

| Candidate value | What the record actually supports | Grade |
|---|---|---|
| **1.8 V** | Nothing on this board or in any iCatch document in the record names a 1.8 V IO bank. DDR3L/LPDDR3 core/DRAM rails do not determine the SoC's UART IO bank level | no support |
| **3.3 V** | One iCatch **V37M** sibling (Lenovo ThinkSmart Cam, third-party blog) captured a boot log at 3.3 V/115200 8N1 — different SoC, different board (T-085 §5; `research/protocol/external-v50-family-boot-evidence.md` §4) | lead only |
| **Datasheet value** | The iCatch V50M product brief (manufacturer, 2019) is **image-only**, with zero literal `UART`/`Serial`/`GPIO`/`115200` occurrences; the V50A datasheet/ball-map portal `dsdoc.icatchtek.com` is account-gated (T-085 §5). No public document describes a part called V50A at all (T-002 §3.3) | **does not exist publicly** |

Consequences, and they are the reason this section is blunt:

- A 3.3 V-oriented front end on a 1.8 V pad is a **damage risk**; an 1.8 V-oriented input on a 3.3 V
  line gives a **false "no output"**. "Receive-only" does not make the connection electrically
  invisible: protection diodes, RX pull-ups and input capacitance all load the node (T-086 §3.1,
  T-091 §2.4).
- The first electrical step is a **measurement**, not a capture: with the board powered only from its
  normal battery/DC source, measure each candidate pad's DC level against a verified ground, and its
  idle-high behaviour. That is minutes with a multimeter and no power needs to be injected (T-085 §8
  item 2). Nothing in this note substitutes for it.

### 2.2 Baud and framing — 115200 **requested**, wire rate **UNKNOWN**

| Evidence | What it establishes |
|---|---|
| UPD `0x40001274 bl 0x40079F18` with `r0=0` (channel 0), `r1=0x1C200` (T-087 §2.1) | the first stage's startup path **requests 115200** |
| APP `sysAppInit 0x400034D0` with the same literal (T-087 §2.2) | the main application requests the same rate on its own console init |
| `console=ttyS0,115200` in the Linux ATAG cmdline (`T-018` T018-7; cited by **T-298 §8**) | the **Linux** stage's console is configured for 115200; whether `ttyS0` is the same `0x100009xx` block is UNKNOWN (T-087 §8) |
| `uartInit` computes `divisor = round(clock/baud) − 1` from a **runtime clock read** (T-087 §2.1, T087-11) | the effective line rate is **not** fixed by the bytes; 115200 is a request |
| Framing | the console open path writes divisor/enables; the 8N1 format calls are on the *peripheral-UART* diagnostics, not traced for the console (T-087 §3.3/§8) — **8N1 is an assumption**, though it is the usual default and the sibling's observed framing |

Practical expectation: **try 115200 8N1 first, then treat a null result as uninformative** — sample the
line at a high rate and decode offline at several rates/framings/polarities (T-091 §2.4 item 5).

---

## 3. What to look for in the log

All strings below were re-read this session from the pinned UPD slice
(`firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, SHA-256 `4bdcdb06…8976`), file offsets =
`VA − 0x40000000`. A string's presence is **not** proof it prints on a given path; the path column
cites the report that traced it.

| Stage | Expected text (string at UPD VA) | Path / citation |
|---|---|---|
| **Boot ROM (unheld)** | **Unknown — no held bytes.** Could be nothing, or a banner/remap line before the UPD speaks. This is the one actor no static analysis can see | T-296 §5.3; T-298 §8 |
| UPD console bring-up | `sysAppInit %d` (`0x4008F19E`); `DRAM Param at %x, %x` (`0x4008F1B6`); `DRAM Param OK` (`0x4008F1F2`) / `DRAM Param error` (`0x4008F1E0`); `Restore DRAM Param` (`0x4008F1CC`) | console init + printf at `0x40001294`; DRAM-param check/restore at `0x40001298` (T-297 §1.1) |
| Key-gate skip | **`skip load FW`** (`0x4008F06C`) | printed at `0x40000C5C/C60` only when the strap/key gate matches; then straight to the card path (T-297 §1.2, T297-2; route-table row 4) |
| Media select failure | `IOtrap %x unknown media` (`0x4008F07A`); `SD1 detect fail` / `SD2 detect fail` | strap/media decode and second round (T-297 §1.2) |
| NAND RSV validation | `Boot from priority %d, rsvA:%xh+%xh, rsvB:%xh+%xh` (`0x400952B2`); on failure `NAND header signature err` (`0x40097F56`) or **`NAND header chksum err`** (`0x40097F71`), `Hdr tolblk wrong %d %d` | `nandRsvHeaderRead 0x4002B7FC` at `0x4002F834`; a failure **suppresses the automatic boot** (T-297 §2.3, T297-6) |
| Persistent boot record | `Boot cfg%d get, ofs:%xh, sz:%xh, str:%s, opt:%xh, …` (`0x400935CA`); `RawCBootGet%x error` (`0x40093767`); `chksum NG` (`0x40095354`); `no boot info` (`0x40093618`) | six `:RAWCBOOT0..5` attempts before the literal fallback (T-297 §1.3–1.4) |
| Image load | `Boot File %s 0x%x` (`0x40091C9D`); `boot Addr = %x` (`0x40093C46`); `FW chksum:%08X` (`0x400954AC`); mismatch `chksum:%08x != %08x` (`0x400937CE`); `file Size is 0` (`0x4009377C`) | `0x4000F270` load/check path (T-297 §2.1) |
| Card path, no file | `card file %s` (`0x4008F0BC`); then **`reboot`** (`0x4008F0DA`) | default `D:\firmware.brn` existence test, then reset-shaped block (T-297 §1.2, §2.4) |
| Card path, `.brn` present | **`iCatch ISP Version [%s.%s]`** / **`iCatch Card ISP Version [%s.%s]`** banner (`0x4009468B`); `BRN file chksum err:%08x` (`0x4009482C`) | card ISP `0x4000FC70 → 0x400172AC` — **this path writes flash; never trigger it** (T-297 route-table row 5) |
| Card path, non-`.brn` file | `Boot File …`; on failure **`FW boot error %x`** (`0x4008F0F3`) | volatile card boot `0x4000F270(path,0)` (T-297 route-table row 6) |
| Monitor (only if the boot attempt returned) | `******************************` (`0x4009AFC4`) and **`* Press 'Enter' to continue  *`** (`0x4008F115`), both printed by `0x40001150` (monitor banner/registration, T-088 §9); then the **`cmd>`** prompt | monitor thread `"Cmd"` created at `0x40009CA0` after `0x400009C4` returns (T-297 §1.1, §4.1) |
| Monitor version lines (on a `ver`/`hwver`-class command) | `SP5K_RELEASE_VERSION  : %s` (`0x40091B71`) → **`MAIN-00.00.13`** (`0x4008F251`); `BASEFW_RELEASE_VERSION: %s` (`0x40091B8D`) → **`23742`** (`0x4008F25F`) | printed by the monitor-side routine `0x40008DFC–0x40008E18`; its entry appears in the monitor-related data block at UPD file `0x9D6D4` (beside the `cmd>` string/timeout words) |
| Monitor `boot` command | help: `To boot from card ...` / `boot < filename >`; handler `0x40009D84`, default entry `0x40000000`, tail `0x4000F270` | the operator-driven **volatile** route (T-297 §4.2, route-table row 7). Not needed for a listening-only log |

### 3.1 Expected transcript on a **normal** boot (PROVISIONAL as a transcript)

1. *(optional boot-ROM banner — unknown)*
2. UPD: `sysAppInit 0`, DRAM-param lines.
3. No `skip load FW` (the gate did not trip). Possibly `Boot from priority …` on the NAND medium,
   then `Boot cfg…` or the `:DEF_FW2` fallback, then `Boot File …` / `boot Addr = …`.
4. Control transfers into the loaded image; the APP's own console output follows (same block,
   T-087 §2.2), then Linux at 115200 if it boots.
5. **No `Press 'Enter'` and no `cmd>`** — a prompt means the boot attempt returned.

### 3.2 Expected transcript on a **failure** boot (PROVISIONAL as a transcript)

- Bad NAND RSV header → `NAND header signature err` / `NAND header chksum err`, **no automatic
  attempt**, then the card path: `card file …` → with no card file, `reboot`. Whether the reset-shaped
  call returns so the monitor is actually reached is **UNKNOWN** (T-297 §2.4, §8 U5).
- Auto-boot read/checksum failure → `RawCBootGet… error`, `chksum:%08x != %08x`, `file Size is 0`,
  `Header read error`; **no retry and no `:DEF_FW1` fallback** (T-297 §2.1–2.2, T297-5).
- Card file present: `.brn` → Card-ISP banner (**dangerous; persistent**); non-`.brn` →
  `Boot File …` and, on failure, `FW boot error %x`.
- If the monitor runs: banner, `Press 'Enter'`, `cmd>`.

### 3.3 Two honest caveats

- **"No output" is ambiguous** between: no pin bonded, wrong pad, wrong logic level, wrong baud/
  framing, a boot stage that prints nothing, and a console whose output is swallowed before init.
  A null capture is *not* evidence that the camera has no UART (T-086 §8).
- **A transcript does not identify the first stage by itself.** Seeing `cmd>` proves the *updater's*
  monitor is running; it says nothing about what selected the updater, and nothing about survival of
  a corrupted main image (T-091 §2.3, §2.6).

---

## 4. Risk class

**Hardware observation only** — opening the camera, listening on a candidate pad, no writes, no
firmware changes, no mode forcing, no strap shorting. It is the **owner's decision, made separately**;
this note neither requests nor authorizes any hardware work, and no equipment is specified as approved.

If the owner ever opens that decision, three constraints belong in its scope from the start:

1. **The standing `.brn` rule still applies at power-on.** Powering the camera is part of observing a
   boot. The first stage's card path defaults to `D:\firmware.brn`, and a `.brn` file is routed to the
   card ISP, which **writes flash** (`0x40001048 → 0x4000FC70 → 0x400172AC`). The card must hold no
   `.brn` file for any observation session; the PTP-side guard has a stated blind spot (format-filtered
   listing), so the owner's card-state attestation is the authoritative check (AGENTS.md, standing rule;
   runbook §61).
2. **Receive-only must be verified in copper** — no driver fitted, no VCC conductor, no pull-up to the
   adapter's supply, one power source and one ground reference (T-091 §2.4 item 4; T-086 §3.2).
3. **A pad may be a strap, reset or enable**, not a signal; loading it is a state change, not an
   observation (T-086 §3.4). This is a further reason the multimeter map precedes any analyser.

The physical risks — opening a densely packed, adhesive/flex-fitted camera; ESD; probe slip; warranty
and serviceability — are unchanged from T-085/T-086 and are the owner's to weigh.

---

## 5. Missing evidence, ranked (cheapest and least invasive first)

1. **Registered high-resolution photographs** of C2 and C3 (both faces, one pad group per frame, with
   a scale and a board-wide fiducial). No electrical risk; may resolve pad count vs footprint and may
   expose a legend; can register C2 to the whole board (T-085 §8 item 3; T-091 §4.4).
2. **FCC exhibits not yet retrieved**: test-setup photos (`8068442`, `8068470`), SAR (`8068471`),
   antenna specification (`8068496`). Lab set-up photos sometimes show a lead attached to the EUT —
   the only *documentary* route to a pad identity (T-085 §8 item 4). **Status: not retrieved.**
3. **A multimeter continuity/voltage map** of C2 (and C1 against the battery contacts/motor
   terminals): DC level, idle-high behaviour, and whether a pad is a strap. Minutes; no injected power
   (T-085 §8 item 2).
4. **An iCatch V50 ball map / datasheet** — `dsdoc.icatchtek.com` is account-gated; without it
   "pad → UART ball" cannot be established even electrically (T-085 §8 item 5).
5. **A service manual / board-view drawing** for PCB `YG03A0QE40J111` — none found publicly
   (T-085 §8 item 6).

## 6. Corrections / contradictions for the lead

1. **`please enter command :` is not a monitor prompt.** In the UPD it is a usage prefix followed by
   `spiwreg[cmd][data][size]` (UPD `0x920F5`), i.e. SPI-register-write help text. Earlier records
   (T-072 §2.3, quoted by T-085 §4/C6) listed it as a string "consistent with a UART monitor". The
   actual monitor prompt is **`cmd>`** (T-297 §4.1). This does not change the transport conclusion
   (T-088/T-089), only the banner expectation.
2. **The runbook's shorthand "console=ttyS0,115200 per T-298"** points at a census report. T-298 is a
   *negative* low-store census that cites the cmdline in its verdict; the primary derivation is
   **T-018 T018-7** (ATAG_CMDLINE construction), and the same 115200 request exists independently in
   the first stage (T-087 §2.1). Cite accordingly if this is promoted.
3. **T-085's C3 "four pads" remains ambiguous on re-inspection**: one pad is elongated, and the group
   reads equally well as two 2-pad footprints. No change to T-085's own stated alternative; recorded so
   a future reader does not inherit "four-pin header" from the shorthand.
4. **No contradiction found** with T-085's C2 observation; the three wetted pads and the
   `YG03A0QE40J111` silkscreen are present in the render as described. I did **not** resolve its
   position relative to the SoC.

## 7. Reproduction

```sh
shasum -a 256 hardware/fcc-filings/*.pdf        # matches hardware/fcc-notes.md §2
for f in hardware/fcc-filings/*.pdf; do python3 research/icatch/scripts/pdftext.py "$f"; done \
  | grep -inE "uart|serial|console|debug|test|jtag|header|connector|TP[0-9]"   # 0 hits
python3 research/icatch/scripts/measure.py crop research/icatch/pages/p2-p09-f0.png out.png 1040 0 1300 320
python3 research/icatch/scripts/measure.py crop research/icatch/pages/p2-p05-f1.png out.png 330 660 560 900
LC_ALL=C strings -t x firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin | grep -E "skip load|Press|NAND header|card file|iCatch ISP|cmd"
```

No firmware, extracted component, ledger or existing report was modified. Crop images used for the
inspection were temporary and are not committed.
