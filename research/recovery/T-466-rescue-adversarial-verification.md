# T-466 — Rescue-preparation adversarial verification (FCC corrections, byte audit, missing steps)

**Task:** T-466. **Date:** 2026-12-18. **Scope:** offline, read-only, per the owner's HOLD — no live work, no camera, nothing executed.
**Method:** every byte claim re-decoded from the pinned artifacts with an independent test (`tests/t466-rescue-verification.py`, 93 checks, exit 0); every FCC claim re-read from the committed 1:1 renders at the §9 rects of `research/recovery/T-085-uart-hardware-evidence.md`. T-464 is treated as the baseline to attack, not as authority (its totals are cited where used).

## Inputs (hash-verified in the test, fail-closed)

| Artifact | Path | SHA-256 (full in test) |
|---|---|---|
| BootROM PA-0 page | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | `772a6128d8e2f1e3…f4b13211` |
| Stock 2.00 APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | `80350bd2bc37b4ce…2f1d923` |
| Signed C1 container | `build/images/t461-c1-lever-fix-signed.dat` | `1ae1180905290106…adaf782f` |

All three match the rescue notes' provenance table. The signed container's APP sits at file offset `0x8FE3D20` (verified by slice-prefix search).

---

## 1. FCC photo corrections (from the committed renders, §9 rects)

### 1.1 C2 vs C3: same-pad hypothesis — **REJECTED** (distinct groups)

Both pad groups sit on board edges carrying the same board-level silkscreen `YG03A0QE40J111`, which is what makes the confusion possible. Morphology separates them:

| | C2 (3 large pads) | C3 (4 small pads) |
|---|---|---|
| Render / rect | `p2-p09-f0.png`, R2 `1040,0 → 1300,320` (wide: `900,0 → 1564,500`) | `p2-p05-f1.png`, R3 `330,660 → 560,900` (wide: `0,500 → 700,1100`) |
| Count / size | **3** large rounded-rectangular solder-wetted pads | **4** small solder-wetted pads, ≈0.8×1.0 mm (152 px/cm calibration) |
| Context | vias + SOT-23 `207/440` nearby; no mounting hole | copper mounting hole below, FPC sockets to the right, green via |
| Board position | top/right edge macro (photo 61) | bottom-left edge (photo 54) |

**Verdict: PASS for "C2 and C3 are distinct pad groups with distinct geometry."** The same-pad hypothesis would require photo 61 to be a macro of photo 54's four pads with one pad hidden and the pad size roughly tripling; the count (3 vs 4) plus the different surroundings rule it out at the resolution available. Residual: T-085 §10's registration caveat (photos 54 and 61 were never registered to each other) means the *positional* separation rests on morphology alone; the pad-count and size differences are visible at the render resolution and need no registration.

### 1.2 C1: "two-conductor red harness soldered to two pads … other end is a moulded black 2-pin plug" — **FAIL as stated**

- In the bare-board crop (`p2-p05-f1.png`, R1 `990,20 → 1290,480`) the free end of the red wire pair is a **single glossy-black teardrop bead** (~4 mm), with both wires entering one end. A 2-pin plug presents a rectangular housing with mating pin/socket openings; the observed object is one bead with two axial leads.
- In situ (`p1-p11-f0.png`, R5 `290,300 → 580,580`) the leads are **taped down with black kapton** at the board edge beside the NANYA NAND. A mating plug would not be taped; a sensor lead would.
- **Replacement reading (PROVISIONAL):** teardrop bead with two axial leads = **NTC bead thermistor** skeleton (2-wire, bead shape, taped placement against the board). The motor-lead reading (T-085's best alternate) is weakened: the leads terminate at the board, not at a motor. Either way **C1 is not a UART candidate** (2 conductors, sensor placement).
- **Honest grade: INCONCLUSIVE electrically.** What turns it into a pass: the Fluke 107 resistance check the notes already schedule (NTC ≈ 10 kΩ at 25 °C with a strong temperature coefficient; a motor lead ≈ low single-digit to tens of Ω).

### 1.3 "Pads 2–4 + TP1–TP4 exposure with SD card plugged" — **label provenance unresolved**

The labels **"Pads 2–4" and "TP1–TP4" appear nowhere in the committed record** (grep-verified across `research/`, `hardware/`, `research/recovery/T-085*`, the rescue notes, and T-464). The task statement gives no rect or photo for them. The substance behind the question, however, is answerable:

- The SD card lives on a **separate sub-board** ("PCB SD CARD BD", Part 1 p. 11 photo 41, `p1-p11-f0.png`): the card plugs in **off the main board**. The card therefore **cannot cover any main-board pad (C1/C2/C3)**.
- In photo 41 the SD sub-board is detached (laid on the mat), so **whether the assembled sub-board + flex overlays a candidate pad is not determinable from the exhibits** — INCONCLUSIVE from photos; verify on the bench with the camera assembled before probing.
- **Action for the lead:** supply the bench photo / pad map that carries the "Pads 2–4 / TP1–TP4" designators (or retract the labels) so this check can be closed.

### 1.4 Corrected bench pad picture + T-085's caution

- **C2 (3 large pads) — probe first:** best UART-shaped candidate (TX/RX/GND is the classic minimal 3-conductor set; solder-wetted; traces entering each; on an edge). Still electrically UNKNOWN.
- **C3 (4 small pads) — footprint-plausible:** equally consistent with two unpopulated 2-terminal components; a higher-resolution photo or the DMM continuity map settles it cheaply.
- **C1 — demote** from "2-pin plug / motor lead" to "thermistor-like bead"; **not a UART candidate either way.**
- **T-085's no-electrical-identification caution STANDS.** Nothing in the FCC exhibits establishes voltage, pin assignment, or function; the DMM (voltage-first) + listen-only steps in the rescue notes §5 remain the gate before any probe is driven.

---

## 2. UART protocol byte audit (independent re-decode; each item: verdict + evidence)

Test checks C1–C12 in `tests/t466-rescue-verification.py` (all PASS). Key results:

| Claim (rescue notes §3–§4) | Verdict | Evidence (pinned bytes) |
|---|---|---|
| UART0, 115200 8N1 | **PASS** | `[0x1354] = 0x1C200` (baud argument into `0x2D38` at `0x0DBC`); `[0x2D70] = 0x0337F980 = exactly 54,000,000`. Divisor = floor((clk + baud/2)/baud) − 1 = **468** → achieved **115,138.6 baud (−0.05%)**. Init stores divisor to `0x10000914`, enable to `0x10000910`. |
| Command table `0xD814`, handlers | **PASS** | All 32 entries parsed; `r=0xC978, w=0xC9B0, j=0xB97C, cachef=0xB6D8, loadfw=0xBC04, uartld=0xBCD4, usbld=0xB0F4` as claimed. |
| Width table (`b=1, h=2, w=2, l=4`) | **PASS** | Table at `0xDBC8`, indexed by `char−0x62`: `t['b']=1, t['h']=2, t['l']=4, t['w']=2` (byte-accurate). The word at `0xC798 = 0xDBC8` is the table-base pointer, so the notes' address is right (add the pointer so the next reader doesn't look for a table at `0xC798`). The `r` parser uses explicit compares with the same values. |
| `0x` prefix mandatory (base-0 parser) | **PASS** | All 0xC9C0 call sites pass a zero base. Decision sites verified instruction-by-instruction: `r` addr (`mov r2,#0` at `0xC858`), `r` size (`ldrb r2,[r3]` endptr byte at `0xC86C` → 0), `w` addr (`0xC654`), `w` value (`0xC6E8`), `j` (`mov r1,#0; mov r2,r1` at `0xB98C/90`). Corner: site `0xC698` passes `base = r7` but is skipped whenever argc ≥ 1 (`bne 0xC6E0` at `0xC688`, and `r7 = (argc != 0)`); dead for any real invocation. **Without `0x`, `j 40000338` parses as decimal** — the notes' warning is correct and byte-verified. |
| `r` size units (`r l 0x40000b94 4`) | **PASS** | The dump worker (`0x31F0`) computes `end = addr + size` and steps by width (`add sl, r8, r6`; `add r4, r4, r5`). **Size is in bytes**: `r l ... 4` = exactly one 4-byte word. The "size-semantics trap" is real only for a reader who assumes elements; the rescue commands are correct. |
| `[0x40000B94]` below summed ranges | **PASS** | The verifier reads `[0x40000B00 + (6·5+7)·4] = 0x40000B94` (table base `[0x40000798]`, count 6 — decoded). Summed/copied RAM ranges are sector-derived (`sector<<9 + 0x40000000`); the smallest sector word in the table is 6 → `0x40000C00`, and the definite first pair `(4,8) = sectors [7, 0x5CC)` → RAM `[0x40000E00, 0x400B9800)`. The loader scratch `[0x40000AD0, 0x40000AE0)` is disjoint and below `0xB94`. **No summed range, copy destination, or scratch overlaps the patched word `[0xB94, 0xB98)`** — so patching it cannot change the re-run's `r7`. |
| `[0x40000B94] = 0x8E05` in both images | **PASS** | Pinned APP word `0x8E05`; signed container's APP (offset `0x8FE3D20`) word `0x8E05`, table base `0x40000B00`, and the cave bytes at `[0xE38274, 0xE38348)` are `0x0` in stock vs `e92d4007…eacf4420` in the signed build. |
| Accept tail after `0x40000598` (no second gate) | **PASS** | Branch census from `0x400005E8` to the handoff at `0x4000078C`: the **only** branch that can leave toward failure is `beq 0x40000700 → 0x4000051C`, the **NAND-read −1 error** (after `cmn r5,#1`) — a loader-read error, not a checksum. No second checksum/ladder gate. *Correction to the notes:* the ladder has **two** compares — `0x40000578` tests `r7 == [0x400007B8] (= 0x88888888, a poison constant)` first, then the uxth compare at `0x40000598`. The rescue keys the second; the notes should say so. |
| Prompt edge from the APP | **PASS** | The failure epilogue (`0x40000778`) does `printf(msg)` then `blx r3` with `[0x400007F0] = 0x31D8`. (`[0x400007C0] = 0x40000A14` is a format *string*, not a code pointer — a misread trap for the next decoder.) `0x31D8` = print `Entering SP-Boot` + loop `0x2DF8 → 0x26EC → 0x2DB4`, no watchdog touch. |

---

## 3. Watchdog / auto-power-off at the prompt — verdict:

**"OFF at the prompt on the C1-failure path" — PASS, with two corrections to the notes' reasoning and one residual.**

1. **The armer is not sole.** Direct `BL` sites to `0xAF1C` are `{0xB90, 0x1094, 0x134C}` (test-verified census). The notes omit `0xB90`:
   - `0xB90` sits in function `0xB80`, which is **dead code**: no BL anywhere, no literal word `0xB80` in the ROM page, **not in the 32-entry command table**, and the APP never BLs to it. It carries no risk, but the "sole armer" sentence must cite all three sites.
   - `0x1094` = arm → `0x788` → `blx 0x40000000` (the post-load jump path). Off the failure path.
   - `0x134C` = the ROM-level load-failure path (`0x1340` → `0xAF00()` gate → arm). Off the C1-failure path (the UPD loaded the APP, the APP verifier failed, `blx 0x31D8`).
   - None of the prompt-loop functions (`0x31D8, 0x2DF8, 0x26EC, 0x2DB4`) BLs the armer (test-scanned).
2. **The zeroing is conditional, not "at reset".** The stores at `0x2D0..0x30C` (16 byte-stores, `0x10000A00` stepping `0x10` to `0x10000AF0` — covering the claimed `0xA00..0xA70` and more) run only if `[0x10000838] != 0` (`beq 0x324` skip at `0x2CC`). `[0x10000838]` **is written** by a clear-block routine (`str` at `0x1488`). The notes' "zeroes all 8 regs at reset" is not literal.
3. **Residual (INCONCLUSIVE):** the hardware **reset values** of the watchdog control regs (`0x10000A00..`) are unproven from the page — if the zeroing is skipped at cold boot and the regs powered up armed, the "off" conclusion would need the armer argument *plus* a bench idle-at-prompt capture (or the SoC reset-value table). No evidence in the page contradicts "off"; the armer argument is the load-bearing leg.

**Scope caveat (not a failure of the rescue):** "confirmed OFF at SPBoot>" holds for the **C1-failure path**. On a *different* failure class (ROM-level load failure via `0x134C`), the BootROM can arm the watchdog if `0xAF00() != 0` before entering the prompt. And "unlimited calm typing time" should still be read as "work calmly but promptly" (battery).

## 4. Alternatives review + missing steps (actionable)

Close reading of the six `cachef`-adjacent commands (MCR-decoded):

| Command | RAM-state effect | Rescue verdict |
|---|---|---|
| `cachef <addr> <size>` | `0xB34` = **D-clean + I-invalidate** (MCR `c7,c11,1` + `c7,c5,1/7`) | **Safe but unnecessary** — the verifier re-reads through the same cache, and the accept tail's `0x788` cleans. The notes' "may be run if needed" is overcautious, not wrong. |
| `cpuwb <addr> <size>` | **D-clean (write-back flush)** (`c7,c14,1` via `0xB14`) | **The correct explicit flush** if one is ever wanted. |
| `cpuinv <addr> <size>` | **D-INVALIDATE-only** (`c7,c6,1` via `0xB0C`) — discards dirty lines | **MUST NOT be run between `w` and `j`**: it would silently discard the patched word's dirty line. Fails safe (the verifier reads `0x8E05`, SPBoot re-enters, no corruption) — but the rescue would dead-end. Add to the "never" list. |
| `loadfw` | Copies NAND header → `0x3F000000`, APP → `0x40000000`; returns to the prompt | Safe **only as a pre-step** (the notes' stale-`0x3F000000` fallback); **must never follow the `w`** — it resets `[0x40000B94]` to `0x8E05`. |
| `uartld` | **Byte-store loop to a parsed address** (`strb r0, [r7], #1`) | **Not a read tool.** A write primitive into arbitrary RAM — a mis-typed address corrupts RAM. Never use as a `r` substitute. |
| `usbld` | USB controller bring-up (`0x10000380` config writes), waits on host | No flash/NAND writes, but it mutates controller state and needs a host; strictly less safe than `r`. |

**Missing steps / defects in the rescue notes to fix:**

1. **`l` must be lowercase (case-sensitive).** The width lookup is a table indexed by `char − 0x62` with a `> 0x15` bailout — `L` (0x4C) falls out of range and defaults to **width 1 (byte)**: `w L …` would write *one byte*, not four. The rescue commands are lowercase ✓; add the warning.
2. **The `w` on `l` requires `addr & 3 == 0`** (0x40000B94 ✓ — already satisfied; harmless to state).
3. **`r` output** is `ADDR: <word> <ascii>`; the notes' "MUST print 00008e05" refers to the word — right in substance, worth one line.
4. **Bare `cachef` (no args) = full-cache flush** (`0x870`). Harmless if typed by accident, but the notes only describe the two-arg form.
5. **The first-compare poison constant** (`0x88888888`) and the NAND-−1 branch belong in the notes' "no second gate" sentence (see §2).
6. **The 0xC698 base corner** (base = argc, unreachable for real invocations) — no user impact for the rescue; it belongs in a footnote so a future reader doesn't mistake it for a live path.
7. The `.brn` standing rule (AGENTS.md) still governs the later stock-restore step; the notes' "Stock restoration" should cite it.

## 5. Verdict table

| ID | Claim | Verdict |
|---|---|---|
| F1 | C2 and C3 are distinct pad groups (geometry) | **PASS** |
| F2 | C1 is a moulded 2-pin plug (T-085) | **FAIL** as stated → PROVISIONAL NTC bead; electrical identity **INCONCLUSIVE** (DMM) |
| F3 | "Pads 2–4 + TP1–TP4" SD-card exposure check | **INCONCLUSIVE** (labels have no provenance; substance answered: card on a separate sub-board; assembled overlay unverified) |
| F4 | T-085 no-electrical-ID caution still stands | **STANDS** |
| B1 | UART0 115200 8N1, init + divisor | **PASS** |
| B2 | Width table `b=1, h=2, w=2, l=4` | **PASS** |
| B3 | Mandatory `0x` (base-0 parser) | **PASS** |
| B4 | `r` size in bytes (`r l … 4` = one word) | **PASS** |
| B5 | `[0x40000B94]` below summed/copied ranges; not overwritten | **PASS** (address mutant demonstrated) |
| B6 | Accept tail: no second checksum gate | **PASS** (NAND-−1 branch noted; first-compare clarification) |
| B7 | Watchdog off at the prompt on the C1 path | **PASS** (with corrections: 3 armer sites incl. dead `0xB80`; conditional zeroing; reset-state residual **INCONCLUSIVE**) |
| B8 | `cachef`/`cpuwb` safe, `cpuinv` dangerous, `loadfw` pre-step-only, `uartld` write-primitive, `usbld` stateful | **PASS** (classification from MCR bytes) |

## 6. Limitations

- The `r7` totals (`0x06658E05` stock / `0x0665DA0E` mod) are **not re-derived** here; the invariance argument (the patch is not an input to `r7`, from the operand/table decode) + T-464's verified totals carry the verdict. A full re-emulation of the loader is unnecessary for the rescue decision.
- FCC verdicts are morphology at the committed resolutions (±8% scale); pads < ~0.5 mm and silkscreen < ~1 mm are below the noise floor (T-085 §10).
- Nothing was executed, probed, or flashed. The live gate (hardware electrical ID + listen-only capture) is unchanged.

## 7. Single best next step

1. **Supply the "Pads 2–4 / TP1–TP4" locations** (lead's bench photo / pad map) so F3 can be closed, and then run the already-scheduled **C2 electrical ID**: Fluke 107 voltage-first + GND continuity to the C2 pads, then listen-only UART capture at 115200 8N1 before any TX is connected. That is the gate for the whole rescue; this verification adds no reason to open the camera sooner.

---

*Deliverables: this report + `tests/t466-rescue-verification.py` (93 checks, all PASS, read-only, hash-verified inputs).*
