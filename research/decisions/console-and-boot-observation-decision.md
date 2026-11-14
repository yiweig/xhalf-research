# Console and boot-observation decision — integrated memo

**Task:** T-091 (documentation only). **Date:** 2026-11-14. **Status:** decision memo consolidating
already-validated reports. **No new disassembly, no extraction, no REA, no device contact, no legacy
playground content, no Notion writes.**

**Sources consolidated (their scopes retained exactly):**

| Tag | Path | Commit / state |
|---|---|---|
| T-087 | `research/disassembly/uart-pinmux-and-initialization.md` | `f3905e9` |
| T-088 | `research/disassembly/updater-console-provenance.md` | `421ea44` |
| T-089 | `research/validation/T-089.md` — independent validator, **governs** | worktree at T-091 time; lead to link commit |
| T-085 | `research/recovery/T-085-uart-hardware-evidence.md` | `b3e1f92` |
| T-086 | `research/decisions/h12-h13-evidence-state-2026-11-13.md`; `research/recovery/xhalf-passive-early-boot-observation-plan.md` | `d0a05ef` |

> **Approval boundary.** Nothing in this document authorizes physical interaction with a camera: no
> opening, no probing or soldering, no adapter / logic-analyser / multimeter connection, no USB
> exchange, no power cycling under instrumentation, no firmware, NAND or media write, no mode entry,
> no trigger file. It also authorizes no new extraction and no Notion or ledger writes. It is a
> consolidation of reports that already exist; every physical step discussed below remains gated on
> separate, explicit owner approval with a stated scope.

**Authority note.** T-089 is the governing validation. Where T-087 or T-088 wording differs, T-089
wins — specifically its Claim-1 correction (six `+0x290` stores, not three) and its qualifier that
the code **requests** 115200 while the wire line rate is **UNKNOWN** (runtime-derived divisor). This
memo re-opened no binaries; every instruction fact is quoted with the source report's own scope.

**Address convention.** `VA = 0x40000000 + slice_offset` is the **PROVISIONAL** link mapping used by
every source report: arithmetic inside an extracted slice, not a physical or MMU address. UPD
container absolute = `0x200 + offset`; APP = `0x8FE3D20 + offset`. All ranges are `[start, end)`,
end-exclusive. Slices: UPD 666,112 B `4bdcdb06…8976`; APP 14,910,464 B `80350bd2…1923`.

---

## 0. Decision in one page

**Recommendation: `UART OBSERVATION CANDIDATE IDENTIFIED`** — and only that. It licenses planning
the *physical identification* of a candidate pad. It does not license electrical connection, and it
does not advance H12 or H13.

**What changed since the T-086 plan was written.** The plan's static prerequisite (§4 there) was
"does any code path configure a UART, which instance, and does the monitor hook bind to UART or
USB-CDC?". That question is now answered, at the code level:

1. exactly one UART instance is initialized on both startup paths, requesting 115200, and its
   register block is named (`0x100009xx`, reached through base `0x10000000`);
2. the updater's registered command monitor consumes that instance — monitor → line reader →
   default getc → ThreadX queue `"Uart0Rx"` ← IRQ `0x23` ISR reading `[0x1000091C]`;
3. the USB-CDC alternative for *this* monitor is **CONFIRMED negative** in this image.

**What did not change.** No pad, logic level, ground reference or wire line rate exists. The
console's own pin-mux is **absent** from both images, so the pin actually carrying it is not derivable
from the bytes we hold. The pre-main selector is still absent. **H12 and H13 both remain UNKNOWN.**

---

## 1. Integration table

Grades are CONFIRMED / PROVISIONAL / UNKNOWN only. "CONFIRMED (scoped)" means the proposition holds
only within the stated image, range, decoder and search class — never a universal negative.

| # | Question | Integrated finding | Primary evidence | Grade | Not established |
|---|---|---|---|---|---|
| 1 | **Does the firmware initialize a UART?** | **Yes.** Both images initialize one console UART with `uartInit(0, 0x1C200, 0, 0)` — channel 0, *requested* 115200, args 3/4 zero. UPD: `0x40001274` inside `0x4000125C`, reached from the CPU0 reset branch `0x40000000 → 0x40000340 → 0x40000434 → 0x400013CC` (entry literal `0x4000125C` at `0x40001400`, handed to the boot dispatch at `0x40082210`). APP: `0x400034D0` inside `sysAppInit 0x40003498`. The three `hal_peripheral_uart` instances (`0x100042A0`/`0x100042D0`/`0x100047A0`) also have init code, but **no startup edge** exists to it (the UPD pin-mux entry has zero callers; the APP init's only callers are `UARTSp5k`, a self-test and shell handlers). | T-087 §§2.1–2.2, 3.3–3.4; T-089 Claims 4–6 (raw `PC+8+imm`, pools `0x4000139C`/`0x40003754` = `0x1C200`) | **CONFIRMED** (instruction presence on both startup paths). Ordering of the UPD console body is **PROVISIONAL** (indirect queue dispatch; scheduler order not proven). Peripheral-UART negative is **CONFIRMED (scoped)**. | That the configuration *succeeds* on device (queue allocation return at `0x4007A00C` is unchecked; a failure leaves the channel handle NULL). Clock gating is UNKNOWN. |
| 2 | **Which instance?** | The **console stream channel 0** of a UART-class controller accessed through base `0x10000000` (stored at console-ctx `+0x20`), register block `0x10000901`–`0x1000091C`: TX `0x10000918`, RX `0x1000091C`, status `0x10000911` (RX-ready mask `0x02`), divisor `0x10000914`, enables `0x10000901`/`0x10000910`; auxiliary writes at `0x10000810`/`0x10000818`/`0x10000832`; IRQ `0x23` → ISR `0x40087C8C`; queue named `"Uart0Rx"` (message size 1, depth `0x40`). Driver: UPD open `0x40087D6C` (divisor `0x40087DE0`, enables `0x40087DE4/E8`), TX `0x40087D54` in `0x40087CF8`, RX `0x40087CA4` in ISR `0x40087C8C`; APP open `0x4002A548` (`0x4002A5BC/C0/C4`), TX `0x4002A530`. It is **not** programmed through any `hal_peripheral_uart` instance. | T-087 §2.1–2.3, §7; T-088 §§2–3 (E4–E15); T-089 Claims 2, 3, 5 | **CONFIRMED** (register addresses are direct instruction operands; base value traced). **PROVISIONAL** that `0x100009xx` is a distinct UART instance rather than a bank of a larger multi-function block. | Correspondence to any `PeriUARTn` number: **UNKNOWN**. Whether Linux `ttyS0` is the same block: **UNKNOWN** (and not needed here). Pin identity: **UNKNOWN** (§1 row 3). |
| 3 | **Is its pin-mux configured (exact writes or scoped absence)?** | **No console pin-mux write was found — scoped absence.** The console open functions (`[0x40087D6C,0x40087E80)`, `[0x4002A548,0x4002A700)`) contain no reference to `0x10004048`/`0x1000404C`; from base `0x10000000` the offset `0x4048` exceeds `imm12` (`0xFFF`), so single-instruction access is impossible. The only console-adjacent non-UART writes are `0x10000810 ← 0x40000`, `0x10000818`, and a `1→0` pulse at `0x10000832` — **semantics UNKNOWN** (clock/reset vs pad control). Exact pin-mux *does* exist for the peripheral UARTs (helpers `[R] = ([R] & ~mask) | (arg0 & mask)` with `arg0 = 0`, i.e. mask-clearing, at `0x40073474`/`0x400734AC` and `0x4002B4B8`/`0x4002B4F0`), but none of those call sites is on a startup path. | T-087 §3.2, §3.4; T-089 Claim 6 (`C6c`–`C6n`, imm12 bound) | **CONFIRMED (scoped absence)** for direct literal/base-offset access in the named console ranges. | Whether the console pins are muxed **at all**, and by which stage. Blind spots stated by T-087/T-089: indirect base computation, table-driven mux, another image or boot ROM. `0x100008xx` meaning: **UNKNOWN**. |
| 4 | **Does the updater monitor consume that UART (proven edge or missing link)?** | **Proven edge, static.** Command loop `0x40009B14 bl 0x40009944` → line reader `0x40009948 bl 0x4007AAB0` (unconditional, before any hook test) → getc pointer `[0x400BA7CC+4]` (`= 0x400BA7D0`) installed by `0x4007AAE8` from `0x4007A05C` with `0x4007A1F8` → `[0x400BA67C+0x80]` override is zero after the BSS clear → `0x4007A18C bl 0x400826BC` (queue receive, timeout −1) ← producer ISR `0x40087C8C` (IRQ `0x23`) reading `[0x1000091C]` under status mask `0x02` → `0x40079E30 → 0x400826B4` (send, timeout 0). **The `[ctx+0x290]` getc hook is never written in-image**: raw scan finds **six** `imm12=0x290` stores — the two ctx setters `0x40009D4C`/`0x40009D60` (`r3 = 0x400A29AC`, zero direct/literal/ADR refs) plus four on a heap FAT object (`0x4005E930`, `0x4005F9C4`, `0x4005F9EC`, `0x4005F9F0`, bases from `0x4005C530` / `malloc+0x30`) — and the reset path zeroes `[0x400A2980,0x400CB980)` at `0x40000460` before registration. T-088's "exactly three stores" is superseded by this six-store census. | T-088 §3 (E1–E15), §2.2–2.4; T-089 Claim 1 (FAIL on the "three" enumeration, PASS on the never-written inference; corrected wording §1), Claims 2–3 | **CONFIRMED (static identity, scoped)**. | Computed-target dispatch into the two setters: **UNKNOWN**. Runtime patching of `0x400A2C3C`: **UNKNOWN**. That bytes **arrive** on a real camera: **UNKNOWN** (hardware). |
| 5 | **Is a physical pad identified?** | **No.** The three FCC internal-photo exhibits contain no textual or silkscreen identification of a test point, header, console or debug interface (text layer: 4 unique line patterns across 30 pages; zero hits for UART/serial/console/debug/test/jtag/header/connector/TP), and no legible reference designators. Best shape-match only: C2, three solder-wetted pads on the `YG03A0QE40J111` edge (photo 61) — conductor count compatible, interpretation **UNKNOWN**. The 2-conductor red harness (C1) is not UART-shaped. No ball map exists (`dsdoc.icatchtek.com` gated). | T-085 §§0, 2, 3, 6, 9.1; T-086 plan §2 | **UNKNOWN** (pad identity). The exhibit-level negative is **CONFIRMED (scoped to the exhibits)**. | Everything tying copper to `0x100009xx`. Register addresses are bus addresses; they carry **no** pad mapping. |
| 6 | **Can the monitor run before the main application?** | **Yes at stage level; not demonstrated as available on a cold or broken-main device.** The monitor is created by the *updater's own* startup path — `0x4000125C` → boot selector `0x40001388` → `0x400007F4` → `0x40009CA0` creates thread `"Cmd"` (entry `0x40009C48`) — unconditionally on the single return of the boot attempt `0x400009C4` (`[0x400009C4,0x400010EC)`, one `pop{…,pc}`). It needs nothing from the installed APP, the filesystem or a predecessor callback. But there is **no pre-RTOS input path**: the reset window touches no console MMIO/struct, BSS is zeroed at `0x40000460`, and pre-`uartInit` printf/getc fail on a NULL handle. UPD and APP are peer images at the same VA and cannot be co-resident. | T-088 §4, §6; T-089 Claim 4 (`0x400009C4` single return; gate byte `0x4009D6B0` gates the watchdog, not input; `C4k` pre-RTOS sweep) | **CONFIRMED (in-image independence from the main application)**. | Whether the updater runs at all on a cold / broken-main device: **UNKNOWN** — this is the pre-main selector, the first missing edge of H13. |
| 7 | **Does this advance H12 (exact edge)?** | **No.** H12 needs *source bytes → destination/length → preparation → branch to those bytes*. This work adds a console **transport** and an input path; it adds no new ingress-to-execution edge. `uartfw` (`0x4000DE30` re-inits channel 0, deletes the console queue, installs raw-capture callback `0x4000B8B4` writing to an operator DRAM address `[0x400A2C60]`) is a stock loader **inside the already-running updater**; no branch-to-payload edge is established for it in this record. | T-087 §2.5; T-088 §5 (uartfw row); T-089 §6 (H12 unchanged) | **UNKNOWN** (unchanged; not upgraded, not refuted). | The exact missing edge: a proven write of received bytes into a destination that is then **branched to** and is executable under the real MMU/cache state. |
| 8 | **Does this advance H13 (exact edge)?** | **No promotion; a useful negative narrowing.** The monitor's input path needs no main-app code, which removes one candidate dependency — but H13's first missing edge is the **pre-main selector**: nothing in either image writes `0x10001300`, and neither image transfers into the other. The elimination value is real: the "USB-CDC console hook" alternative for *this* monitor is closed for this image, so the transport is UART and any future observation of the monitor is a UART question. | T-088 §0, §5; T-089 §6 (H13 unchanged, narrowed negatively); T-086 C1 | **UNKNOWN** (unchanged). | The exact missing edge: a pre-main stage that selects and enters the updater/recovery stage without the installed main, plus a persistent-stage and restore-dependency inventory. |

---

## 2. The eight mandated questions

### 2.1 What transport is the monitor actually connected to?

**UART — channel 0 of the SoC UART-class controller reached at base `0x10000000`, using the register
block `0x100009xx`, with IRQ `0x23` and a ThreadX queue named `"Uart0Rx"`.** Not USB, not USB-CDC,
and not any `hal_peripheral_uart` instance. "Channel 0" here is a *stream* channel index; it is a
different numbering space from hardware `PeriUART0`. Grade: **CONFIRMED (static, scoped)**.

### 2.2 Evidence?

The edge chain is instruction-level and was recomputed independently (T-089, 90 checks, 0 failures):

- **Monitor side:** loop `0x40009B14 bl 0x40009944`; line reader calls the default getc
  `0x4007AAB0` twice (`0x40009948`, `0x40009998`), *before* testing the optional hook at
  `[0x400A29AC+0x290]` (`0x40009954` word `0xE5933290`).
- **Why the hook is NULL:** six `imm12=0x290` stores exist; the two ctx setters are unreferenced
  (0 direct `B`/`BL`/`BLX-imm`, 0 literal, 0 ADR, 0 thumb alias) and the other four are on a heap FAT
  object. The reset path additionally zeroes `[0x400A2980,0x400CB980)` — which contains
  `0x400A2C3C`, `0x400BA67C` and `0x400BA7CC` — before the console is used.
- **Queue:** created `0x4007A00C bl 0x400825A0` with name `"Uart0Rx"`, size 1, depth `0x40`;
  handle stored at `[chan+0x10]` (`0x4007A024`); send/receive wrappers check `TX_QUEUE_ID`
  `0x51554555`.
- **Producer:** IRQ `0x23` installed at `0x40087DB4`/`0x40087DBC` with handler literal
  `[0x40087E20] = 0x40087C8C`; the ISR reads `[0x1000091C]` (`0xE5D4191C`) after status `0x911`
  mask `0x02`, and calls `[ctx+0x1C] = 0x40079E30` → queue send.
- **Same controller on both sides:** `0x10000918` (TX) and `0x1000091C` (RX) are the registers the
  console opens program; the fault path (`0x40068FF4`, polled) reads the same two.
- **Negative controls that were run:** swapping TX/RX register direction breaks the claim; offset
  `+0x291` yields zero stores (an offset misread would silently "prove" absence); wrong `Rn` splits
  the ctx setters from the FAT stores.

**Scope limits stated by the sources and retained here:** computed `BLX rN`/`LDR PC` dispatch,
register-offset stores, other images, and runtime patching are outside the search. The claim is
"no **in-image** store targets `[0x400A29AC+0x290]`, and the default getc path is polled
unconditionally" — not an absolute "never".

### 2.3 Does UART observation still make technical sense?

**As a plan, yes — with a definite software target and no identified physical one.** Three things
improved:

1. **A target peripheral now exists.** T-085/T-086 had to say "if no UART is muxed, the observation
   has no target". There is now a named block (`0x100009xx`), a named consumer chain, and an
   initialization site on both startup paths. That is qualitatively new and is the entire basis for
   the label below.
2. **Output is plausible at the code level.** Both startup paths install the put/TX chain that ends at
   `[0x10000918]`; the UPD console-init function installs its output routines (`0x40001278`,
   `0x40001284`), calls `0x4007FFE4` (`sysAppInit` per T-088 §4), and reaches a printf-family call at
   `0x40001294` with a format literal at `0x4008F19E`; the boot selector issues its own printfs before
   the monitor exists. So if this stage runs, bytes are written to that block. Grade: **PROVISIONAL** (no byte was
   observed; the driver could be unclocked, and a NULL queue would swallow output).
3. **The transport ambiguity is closed**, so an observation would no longer have to consider a CDC
   channel for this monitor.

Three things did **not** improve, and they are decisive for feasibility:

- **The console's pin-mux is not in the images.** The exact write that would name a pin/function does
  not exist in either slice; `0x100008xx` is written but its semantics are UNKNOWN. It is therefore
  possible that the console pins are muxed by a stage we do not have — or are **not bonded to any
  accessible pad at all** (an internal header on a flex, or no bring-out).
- **No electrical parameter exists**: voltage, ground, and wire rate are UNKNOWN (the divisor is
  `round(clock/baud) − 1` from a runtime clock read; 115200 is *requested*, not measured).
- **A transcript would still be ambiguous about stage.** A capture that starts at the updater/monitor
  proves only that the updater runs; it says nothing about a pre-main selector.

**Verdict:** technically coherent as a *plan*, not feasible as an *experiment* today. The candidate is
a **software** target; the only physical item on the board is a shape match (C2), not an identified
pad.

### 2.4 What must be established about physical pin identity and electrical characteristics before any connection?

All of the following, and none of them is currently known:

1. **That the console controller is bonded to an accessible pad** — requires a ball map (account-gated,
   unavailable) or an electrical continuity map, not more photo reading.
2. **Which pad, and whether it is a signal or a strap/reset/enable.** T-085's C2 is a shape match only;
   loading a strap changes boot behaviour, which is a state change, not an observation.
3. **Logic level** (1.8 V vs 3.3 V vs other), measured, at power-on. Do not import the sibling V37M
   value; a 3.3 V-oriented front end on a 1.8 V pad is a damage risk, and vice versa produces a false
   "no output".
4. **A verified ground reference** and a single power source, with the capture chain verified
   receive-only **in copper** (driver physically absent, no pull-up to adapter VCC, no VCC conductor).
5. **Idle state and framing** — capture raw samples at a high rate and decode offline; do not commit
   to 8N1 or to 115200; test both polarities and several rates.
6. **Whether the pad is reachable in the assembled camera**, and an abort/damage plan.

The T-086 observation plan's own gate **G0** ("a named pin/function and a plausible pad
correspondence") is therefore **not met**. G1–G5 are not met by definition.

### 2.5 Does USB-based observation offer a better alternative?

**It is lower-risk and worth doing for a different question, but it cannot reach this console.** Stated
plainly:

- **The UPD monitor is not USB.** There is no edge from any USB code to the console queue handle
  (`[0x400BA67C+0x10]` is written only at `0x4007A024` and `0x40079FA8`) or to the getc pointer
  (`[0x400BA7D0]`, written only at `0x4007AAE8`). USB observation therefore **cannot** read or type
  into the command monitor validated by T-088. Grade: **CONFIRMED negative (this slice)**.
- **What USB can do:** the APP's USB personalities are, in principle, observable at enumeration from
  a host with the designed external port — no opening, no probes, no unknown pads. That tests a
  *different* hypothesis: does a boot stage expose a USB endpoint before the main application?
  Grade: **PROVISIONAL** as a plan (no enumeration was performed; the personality selector `[r5+8]`
  is unresolved).
- **What USB cannot do either:** the app-side vendor `0xFD` loader route is excluded as usable without
  the main application (T-070/T-076/T-041, validated T-071/T-077), so USB enumeration cannot
  demonstrate cold recovery.

**Conclusion:** USB is a complementary, cheaper, lower-risk channel for boot-stage *presence*; it is
**not** a substitute for the UART question and must not be described as reaching the updater monitor.

### 2.6 Is the early-stage selector still the dominant unknown?

**Yes, unchanged and dominant.** Nothing in T-087/T-088/T-089 touches it: no writer of `0x10001300`
in either image, no transfer between the peer images, no package field naming the updater. The console
work adds an *observation channel* that could inform the boot-stage picture; it does not add a
selector edge. The selector remains C1 in the T-086 edge map and the first missing edge for H13.

### 2.7 Cheapest next evidence source capable of changing H12/H13?

**An earlier-stage artifact — obtained without modifying the device.** Only that category can contain
the selector, and the cheapest acquisition has zero device risk: **ask whether a file already exists**
(an owner-held or vendor/service-supplied BootROM / first-stage / U-Boot / service-firmware image).
If no such file exists, a read-only NAND readback is the only remaining route; it is a *physical*
procedure (opening, possibly chip-off) with its own approval and its own plan.

Two cheaper items are worth naming but must not be oversold: **higher-resolution, registered teardown
photographs** (no electrical risk; could resolve C2/C3 and possibly expose a legend — but cannot change
either hypothesis grade), and **external USB enumeration** (no opening; can show whether a stage
enumerates before main — still only raises/lowers plausibility). Neither is "capable of changing
H12/H13"; both are capable of changing the *plan*.

### 2.8 Has further static research reached diminishing returns?

**Yes, for H12/H13 decision value.** The residual static items are real, bounded, and low-value:

| Residual static item | What it would buy | Decision value |
|---|---|---|
| Computed-target sweep for the two hook setters `0x40009D44`/`0x40009D5C` (all `BLX rN`/`LDR PC` sites loading from BSS/data tables) + second-disassembler confirmation | Converts the scoped "no in-image writer" into an airtight in-image "no dispatch writer" | **Low** — even a non-NULL hook would not remove the UART path: the line reader polls the default getc first, unconditionally (`0x40009948`) |
| USB personality source `[r5+8]`; `0x40E38074` init-gate lifecycle | Attribution/robustness only; a mid-session change stalls, not early-copies | **Low** |
| `0x100008xx` semantics (clock/reset vs pad control) | Would matter for the pin question — but is not resolvable from these slices; needs a boot-ROM/first-stage artifact or a measurement | **Low statically / medium physically** |
| Console stream drain task; Linux `ttyS0` ↔ `0x100009xx` mapping | Cosmetic to the transport identity; not needed | **Low** |

**Stop condition (adopted):** no further function-level trace of these two slices for H12/H13 unless
it targets a *specific* named missing edge and has a falsifiable outcome that changes a grade.
Physical work is governed by the approval boundary, not by static progress.

---

## 3. Hardware reconciliation with T-085

T-085 is not contradicted; it is **partially superseded at the software level and unchanged at the
physical level**. The distinction matters, because the easiest error here is to read a register
address as a pad.

| T-085 statement (2026-11-13) | Status after T-087/T-088/T-089 | Change |
|---|---|---|
| "Repository-wide there is no pin-mux, GPIO or pad-mapping analysis" | There is now a bounded pin-mux analysis: exact mask writes for the three `hal_peripheral_uart` instances, and a **scoped absence** for the console. No pad mapping exists. | **Superseded (analysis), not (conclusion)** |
| "`PeriUART0/1/2Rx` look like pin-mux function identifiers" | They are **RX-IRQ names** passed as an argument to IRQ registration (`0x400726D8` → `bl 0x4008281C`; APP `0x40099458`), with no `blx` of the loaded pointer. | **Corrected** |
| "Which UART port / which pins — UNKNOWN" | Port/block **now identified in software**: console UART at `0x100009xx` via base `0x10000000`. Pins remain **UNKNOWN**. | **Half-answered** |
| "The monitor transport (UART vs USB-CDC) is UNKNOWN" (T-072 §2.3, quoted by T-085 C6) | **UART**, proven edge-by-edge; the CDC alternative is closed for this image. | **Resolved** |
| "Baud rate of any boot-stage output — UNKNOWN" | Still UNKNOWN on the wire; what is now known is that the code **requests** 115200 and derives the divisor from a runtime clock. Do not restate as "115200 8N1". | **Refined, still UNKNOWN** |
| "A UART is bonded to a pad on this board — UNKNOWN" | **UNKNOWN, unchanged.** No firmware evidence bears on bonding. | **No change** |
| "Logic level — UNKNOWN, do not assume 3.3 V" | **UNKNOWN, unchanged.** | **No change** |
| "A serial tap is reachable in the assembled camera — UNKNOWN" | **UNKNOWN, unchanged.** | **No change** |

**What the firmware evidence changes:** a real UART0-class console exists in software, is initialized
on both startup paths, and is the monitor's transport. That converts the observation question from
"is there a UART at all?" to "is *this* UART brought out to copper?".

**What it does not change, and must not be made to change:**

- **No pad mapping is derivable from register addresses.** `0x10000918` is a bus offset, not a ball or
  a pad. No schematic, ball map or continuity measurement exists; none is invented here.
- **No voltage, ground or line rate** is implied by the configuration.
- **No connection to any pad is recommended.** Specifically: do not attach an adapter to C2, C1, C3 or
  any other pad on the strength of this memo. C2 remains a *shape match* of unknown function; C1
  remains most plausibly power/motor.
- **No claim that the console UART is `PeriUART0`** or that the peripheral instances are irrelevant to
  other subsystems (the AP6256 Bluetooth host interface is a known UART false positive, and no
  firmware link to it was found either way).

---

## 4. Recommendation

### 4.1 The label

**`UART OBSERVATION CANDIDATE IDENTIFIED`** — for the console/boot-*observation* question, and only
for that.

The label means: a specific, validated software target now exists (one UART instance, one consumer
chain, one register block, on both startup paths), so it is defensible to spend effort on **physical
identification** of a candidate pad. It does **not** mean a capture is feasible, safe or authorized.
The remaining blockers are physical, not informational: pin/mux identity, bonding, voltage, ground,
and line rate.

The other three labels were considered and rejected for this question:

| Label | Why not |
|---|---|
| `USB OBSERVATION PREFERRED` | The monitor is not USB (CONFIRMED negative in this image), so USB cannot reach the console that the whole T-088 result is about. USB is complementary for a different hypothesis, not preferred for this one. |
| `EARLIER-STAGE ARTIFACT REQUIRED` | This is the correct description of the *route to changing H12/H13* (§2.7), not of the console question. Adopting it here would discard a real, newly identified software target and confuse two different decisions. Recorded as a constraint, not as the recommendation. |
| `STOP — INSUFFICIENT EVIDENCE` | Too strong: the transport, the instance and the consumer chain are established, which is exactly the "target found" outcome the T-086 plan's §4.4 contemplated. It would become correct if the candidate is later shown to have no external pin (see the flip condition in §4.3). |

### 4.2 The shortest missing-evidence chain

Ordered; each link carries its status. **Nothing beyond M0 is satisfied today.**

| # | Link | Status |
|---|---|---|
| **M0** | Console UART initialized on both startup paths, monitor bound to it, transport not USB | **CONFIRMED** (T-087/T-088, validated T-089) |
| **M1** | **Pin/mux identity**: either a static pin-function/mux write for the console (absent from these slices), or a primary map (ball map / schematic) naming the console's balls | **MISSING** — the `0x100008xx` block is the only static lead and its semantics are UNKNOWN |
| **M2** | **Bonding**: continuity from a candidate pad to the console ball, or a documented assembly link (header/flex) | **MISSING** — needs a ball map plus a measurement, or a service document |
| **M3** | **Electrical characterisation**: DC level at power-on, verified ground, strap-vs-signal | **MISSING** — measurement only |
| **M4** | **Capture feasibility**: receive-only verified in copper, raw sampling, framing/rate hypotheses | **MISSING** — depends on M3 |
| **M5** | **Observation**: does any stage print, and which stage speaks first | **MISSING** — the actual capture |
| **M6** | **Recovery inference**: broken-main independence, persistence, restore | **NOT OBTAINABLE from a healthy-boot capture** — needs an earlier-stage artifact or a prohibited failure-path experiment |

**Shortest path to a *justified* capture attempt:** M1 **or** M2 from an independent source (a primary
map, a service document, or a registered high-resolution photo that resolves a labelled pad), then M3,
then M4. **Shortest path to changing H12/H13:** none of the above — it is §2.7's earlier-stage artifact.

### 4.3 What would change this recommendation

- If a higher-resolution photo or a primary map shows the console controller has **no bonded external
  pin** → the label becomes `STOP — INSUFFICIENT EVIDENCE`.
- If a primary map shows the console *is* bonded to an identified pad → M1/M2 become partly satisfied
  and the next gate is a qualified electrical map (M3), still not a capture.
- If a future artifact shows the console is the Bluetooth host UART → the candidate is a false
  positive and the label becomes `STOP`.

### 4.4 Smallest next action this memo recommends

**Owner-side, no electrical risk, no device modification:** request a registered, higher-resolution
photograph set of the main board (both faces, one pad group per frame, with a scale and a fiducial),
and ask whether an earlier-stage artifact can be supplied. Neither action is authorized by this
document; both are *proposals to the owner*.

**Not recommended:** any probe, adapter, soldering, USB exchange, mode entry, or capture attempt.

---

## 5. Approval boundary (restated)

| Category | State after T-091 |
|---|---|
| Reading already-approved slices / reports | Permitted, and already done by the source tasks |
| New extraction, decompression, or importing new components | Requires separate approval; not authorized |
| Opening the camera; probing; soldering; multimeter; logic analyser; USB-UART adapter | Requires separate, explicit owner approval with a named scope, equipment and abort plan; **not authorized** |
| USB enumeration test, power cycling under instrumentation | Requires separate approval; not authorized |
| Firmware / NAND / media write; ISP or vendor-request exchange (`uartld`, `usbld`, FRM); trigger file; calibration/service/ISP mode | Not authorized by any document in this task |
| Broken-main / corruption experiment | Prohibited |
| Notion writes, ledger edits, commits | Not performed by this task |

---

## 6. Provenance and limits of this memo

- **Consolidation only.** No binary was re-opened for T-091. Instruction facts, addresses, pool values
  and scopes are quoted from T-087/T-088 and are used only where T-089 independently recomputed them
  (or where T-089 recorded a correction, which is applied here — six `+0x290` stores; "requested
  115200 / line rate UNKNOWN"; APP BSS-initial-zero untraced by both reports, so APP channel-0
  direct-open is PROVISIONAL for standalone APP, which does not affect the UPD transport conclusion).
- **Validator status.** T-089 (`tests/t089-verify.py`, 90 checks, 0 failures, exit 0) was present in
  the worktree but not yet committed when this memo was written; the lead should link its commit hash
  when promoting.
- **Not promoted here.** No claim in this memo is a new CONFIRMED finding. Promotion of the corrected
  T-087/T-088 texts, and any H12/H13 grade, remain lead-only actions per `AGENTS.md`.
- **Model-level caveat inherited from T-085.** Every hardware statement about "this board" is a
  statement about the photographed unit; read as an X-half statement it is PROVISIONAL (strong).
- **Single best next experiment (this track):** obtain a primary pad/ball identification for the
  console controller — a registered high-resolution photo set, or a service/ball-map document. It is
  offline, risk-free, and is the only item that can move M1/M2 without touching the camera. For
  H12/H13, the next experiment remains an earlier-stage artifact acquisition, not another trace.
