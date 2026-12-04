# The X half (X-HF1) execution & recovery feasibility map — 2026-12-04

> **CORRECTION NOTE (dated 2026-12-04, added after the T-303..T-306 tooling audit; this map's body is NOT rewritten).**
> The blind evidence audit T-304 (sealed `e8fc93a`; reconciled `7b70714`) and the negatives inventory T-305 (`c60ac38`) falsified parts of this map. Read the affected sections against these records.
>
> - **Failure F107 (XHF-521).** On this unit the strap name is blank (T-300), so the default `D:\firmware.brn` goes to the generic boot loader `0x4000F270`, **not** to the card ISP. The ISP mechanism stands. Automatic card entry into it on this unit is CONTRADICTED.
> - **Failure F108 (XHF-522).** The ISP's DRAMPAR3 reject (rc 0xF) can follow write-shaped calls. "Rejection before any write" holds only for the checksum, storage-type and first-pass size-fit rejects.
>
> **Sections invalidated or narrowed:**
>
> - **§1** (the H13 summary: "the designed cold-recovery path", "the recovery agent").
> - **§3 #1** ("exactly one automatic volatile route"; F104 re-scoped). **§3 #3** (the C1 commit-point and `0x400009D8` caveats). **§3 #4** ("rejection returns before any write-shaped call"; the C4 refinements). **§3 #5** (a property of the four containers, not of the routine). **§3 #6** (the asymmetry argument assumes ISP entry).
> - **§5's `.brn` row** (the mechanism sentence is corrected in AGENTS.md).
> - **§6's "The four `FPUPDATE.DAT` files are your recovery images"** advice. With a blank strap name, a card file at the default name is *booted* by `0x4000F270`, not installed by the ISP. Do not rely on that advice.
>
> **Also corrected (T-305):**
>
> - **N5:** the no-crypto negative now rests on T-305's crypto-constant scanner.
> - **N11:** "(and so its installer)" is unsupported.
> - **N12:** `RawCBootGet` has 6 callers, not 3.
> - **Five existing-test defects** are recorded, with replacement tests in T-305; the original tests were not edited.
>
> The current H13 state is the **appended `H13 CURRENT STATE` note at the end of §3**; the same
> content is on XHF-27 for readers with Linear access.


**What this is.** AGENTS.md's success criterion for this phase is "a validated, bounded
execution/recovery feasibility map that separates demonstrated primitives from missing edges
and persistent-write hazards, and identifies the smallest decisive next experiment." This
document is that map. It is written to be read standalone, six months from now, without the
runbook, Linear, or any conversation. It summarizes and cites; it re-investigates nothing.

**How to read the citations.** Every claim carries its record IDs and where its evidence lives:

- **F-numbers** are Findings (confirmed claims) and Failures (overturned claims / corrections)
  on the Linear board (team `XHF`; e.g. `F105 = XHF-514`). The two sequences are independent —
  `Finding F104` and `Failure F104` are different records.
- **T-numbers** are tasks; their evidence lives in `research/disassembly/T-XXX*.md` (analyst),
  `research/validation/T-XXX.md` (independent validator), and `tests/tXXX-*.py` (deterministic,
  hash-pinned scripts) in the GitHub repo `yiweig/xhalf-research`. Commits are cited where the
  record names them.
- **SNN** refers to the live-session log `research/runbooks/h12-live-session-log.md`
  (S1–S66, 2026-11-23 to 2026-12-03). The earlier hardware session has its own runbook
  (`research/runbooks/h12-first-hardware-session.md`).
- The frozen ledgers `findings/confirmed.md` (items 1–40), `findings/hypotheses.md` (H1–H13)
  and `findings/failed-attempts.md` (F1–F32) are the pre-cutover historical record.

**Grades and BASIS.** Grades are the project's: **CONFIRMED**, **PROVISIONAL**, **UNKNOWN**
(and **DETECTED** for observation-only byte signatures). Each consequential claim also states
its **BASIS**: **LIVE** (observed on the owner's camera, in an owner-gated round),
**STATIC+VALIDATED** (independently re-derived from the pinned bytes by a second agent with
its own decoders), or **STATIC** (single-analyst). The project's strongest anchors are static
predictions later confirmed live; they are named wherever they occur.

**Inputs.** The owner-supplied firmware: four `FPUPDATE.DAT` containers under
`firmware/original/{1.01,1.20,1.30,2.00}/` (SHA-256 in `container-map.md` S1; 2.00 =
`3c1c6629…755d68`, 165,795,434 B), and two approved extracted slices
(`firmware/extracted/2.00/`): the first stage / updater
(`updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA `4bdcdb06…f4048976`) and the main
application (`main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA `80350bd2…f1d923`).
All byte addresses use the inherited **PROVISIONAL** mapping `VA = 0x40000000 + slice offset`
(now live-anchored: the computed window descriptor `L1[0x40E]=0x40E15406` was later measured
exactly — S33; and the whole APP span is identity-mapped at runtime — F99).

---

## 1. Summary

The project set out to answer two questions about the owner's Fujifilm X half (X-HF1) camera,
working offline from its own firmware: **H12** — can host-supplied code be made to run in the
camera's RAM only (volatile, nothing written to flash)? **H13** — if the installed main
firmware were broken, does the camera have a recovery path that does not depend on it?

**H12 — answered YES, live-proven on the owner's camera, with a bounded scope.** A 2-byte
text file (`EnablePTPAP.txt`) placed on the SD card makes the camera's USB picture-transfer
mode accept undocumented vendor commands. One of them (`0x1027`) reads and writes a window of
the camera's RAM that overlaps live filesystem function-pointer state. Writing 16 bytes there
redirects two hooks that the camera's own card-mount machinery calls; a trigger (physically
popping the card, or — proven later — one ordinary file-list request over USB) fires them.
Host-supplied ARM code placed at a known-safe RAM address then executes, and the same
mechanism has read the camera's CPU registers, its complete memory-management tables, an
arbitrary bounded range of Normal memory, and physical address 0 (the boot ROM's vector
table), returning all of it to the host. Every round restored what it touched and verified
the restore; every round ran behind the owner's explicit go. The scope, stated plainly: this
is **volatile, application-dependent execution** — it requires the *running main application*
(the hooks and the arming path live inside it) and the `EnablePTPAP` file on the card; it is
**not** a recovery route and was never used as one.

**H13 — answered as a design map, STATIC+VALIDATED, deliberately not live-tested.** The
camera's first-stage loader contains a designed cold-recovery path: if the installed main
firmware fails to boot (checksum mismatch, zero size, read error, or a damaged NAND
reserved-block header), control falls through — with no conditional, by construction — to a
card-file path whose default name is `D:\firmware.brn`. A `.brn` file is routed to the
in-system programmer, whose accepted format is **the `FPUPDATE.DAT` update container itself,
byte-for-byte and unchanged** — the four owner-supplied files already satisfy its only
content check. The ISP rewrites the application slot and the NAND reserved-block header —
**never the first stage itself**, so the recovery agent cannot destroy the recovery path. A
damaged reserved-block header is itself a route to the card path, so an interrupted ISP costs
the *automatic* boot, not the recovery path. This is a static conclusion, twice-validated,
and it should stay untested on this camera: the test would mean deliberately pointing a flash
writer at the owner's camera (see S5, the standing `.brn` rule).

**The camera's state today:** stock and un-armed. The last live session (the strap-block
read, S65) ended with all five rounds PASS in a four-second arc and the camera answering
normally; nothing is left armed, and a power cycle returns it to stock.

**What was never done:** no firmware was ever flashed; no NAND write was ever issued by us;
no `.brn` file was ever created, staged, or placed on any card; no monitor (shell) command was
ever issued on the device; no unknown extracted code was ever executed. The **one
persistent-side effect of the entire live program** is the 2026-11-30 `0x1025` trigger's
COLDDATA save (S18–S20, Failure F63): the trigger fired the firmware's own
save-what-RAM-holds routine, which re-stamped the calibration record's checksum
(`0x32 to 0x4D`; content otherwise unchanged), and its `ResetUIDefaultSetting` call reset the UI
language to Portuguese for one boot (the owner fixed it from the menu; the store is
`B:\USER_RES\UISETUPO.BIN`) and the clock to 2025-01-01 (the owner re-set it). Both
consequences are fully diagnosed and closed (S20 addendum); the settings inventory is in S6.

---

## 2. H12 — volatile execution: the demonstrated chain

In plain terms: the camera, when it sees a marker file on the card, exposes a small remote
control over USB that can write into a specific part of its own working memory. That part
contains function pointers the camera calls every time the card filesystem is remounted. By
pointing one of those at code we supply, our code runs *inside* the camera's own card-mount
routine — with the camera's own cache-maintenance helpers available to make the freshly
written bytes visible to the CPU. Every link below was observed live unless marked otherwise;
each round followed the same discipline (baseline, arm, verify, trigger, read, restore,
verify restore) and the camera ended every session in its stock state.

| # | Link | The fact | BASIS | Record |
|---|---|---|---|---|
| 1 | **The gate** | A 2-byte `EnablePTPAP.txt` (`1\n`) at the SD root, present at a normal boot with the card in, arms the vendor ops on the USB-PTP lane; every read answers `0x2001` with the 5-param reply shape. | LIVE | S17; F79 |
| 2 | **The window** | Vendor op `0x1027` reads and writes the host-reachable RAM window `[0x40E4DF02, 0x40E5DF11)`; the write arm lands 16-byte values and read-back verifies them. | LIVE | S17–S18; F79, F80 (XHF-386: the window overlaps live function-pointer state) |
| 3 | **The live state in the window** | The k=0 VFS hook slot `0x40E4F12C` holds the installer family `{0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58}`; the `+0x890`/`+0x8AC` slots sit 0x122E/0x1232 into the same block family; the free-list heads are window-adjacent. | LIVE | S17; F81 (XHF-393) |
| 4 | **The hooks** | `FreeNode` (`0x4005C490`) loads the `+0x890` slot and `blx r3` at `0x4005C528` with `(rec, node)` under the VFS lock, the return tested signed `>=0`; `AllocNode` sets the hook args from live `r5/r4` and, on the taken post-hook path, stores through `r4` (`str r3,[r4]` at `0x4005C71C`) — the store that sealed the round-1a crash cause (S64). | STATIC+VALIDATED, then LIVE-consumed | T-233/T-234, validated T-235 (@ `28db1e3`), F82; the live consumption S24 |
| 5 | **The triggers** | (a) The card pop: the unmount half executes `FreeNode` — live-proven as the consumption path (S21–S24). (b) The **zero-pop k=1 trigger**: one ordinary PTP `0x1008` file request (on a JPG object) fires the armed hook deterministically at k=1, `n==2` (one request, two opens) — live-proven twice in the pilot, then 23 more rounds to dump the whole L1 map with **zero card events**. | LIVE | (a) S21–S24, F82; (b) T-280/T-281, the T-282 pilot (S39), T-283's `n==2` confirmed 23 times (S40) |
| 6 | **The cache recipe** | Firmware-resident maintenance helpers make freshly written bytes executable: `DCCISW`/`DCCSW` clean + `ICIALLU` invalidate, or the merged `0x40002740` (clean + invalidate in one call — a first-ever invocation, live). **Sufficient, not proven necessary** (no gadget-free control round exists — Failure F68, XHF-428): the writer core is the same core (the USB thread), and the measured hierarchy (CLIDR `0x0A200023`: separate L1 I/D, unified L2; the owner's field decode LoUU=1) says per-core I-then-D maintenance covers coherency. | LIVE (sufficiency) | S27–S28, S31; Failure F68's correction on the record |
| 7 | **Host-supplied code executes** | The 32-B A32 shim at `0x40E4E900` ran: its counter moved `0x5A5A0000 to 0x5A5A0001` (one free), then the merged round to `0x5A5A0003` (three frees, walk-consistent). **A static prediction confirmed live** (the walk-pair accounting predicted n exactly). | LIVE | S27, S28; F83 (XHF-414); the F84-era merged round (S28); the payload trio grouped in XHF-13's grade |
| 8 | **Exfiltration** | The read-out round executed host code that snapshotted each freed node and returned the filesystem teardown's anatomy (the record object `0x41809200`; the freed run root, cwd, leaf). | LIVE | S29; F85 (XHF-427) |
| 9 | **CP15 / register reads** | The runtime register snapshot through the hook: **the chip is a Cortex-A7** (MIDR `0x410FC075`), CPSR `0x6000001F`, SCTLR `0x20C5187D` — **exactly the earlier static reading, now runtime-confirmed** (a strongest anchor); TTBR0 `0x3F00404A` / TTBCR `0x21` — the values the L1-read design predicted (second anchor). | LIVE | S31–S32; F86 (XHF-437) |
| 10 | **The L1 map** | The runtime first-level table, live-read in pieces (F88: `L1[0x3F0]=0x3F006401`, the page-table form **exactly the static chain's word** — third anchor), then the **complete 1030-entry map, dumped pop-free** (F99): 1024 identity sections (every one `VA==PA`, XN=0), 1 page-table pointer, 5 Device-MMIO sections at `L1[0x100..0x104]` (the strap/controller region; the "reserved encoding" label corrected by the owner — Failure F99, XHF-483), **no mapping of PA 0 and no entries below `L1[0x10]`** (low VA faults at runtime — F72's refutation vindicated in hardware, S33). | LIVE | S33, S38, S40; F88 (XHF-447), F99 (XHF-482) |
| 11 | **Bounded arbitrary reads** | The mode-2 payload reads any proven-Normal range (88 words at a time, checksum-verified, descriptor-checked: `RES_DESC 0x3F005415`, five live confirmations). | LIVE | S34; F89 (XHF-452) |
| 12 | **C-prime at PA 0** | The map, read, restore one-shot: temporarily mapping physical page 0 read-only, reading 88 words, unmapping, restore verified by read-back. **The boot ROM seen for the first time** — a complete A32 vector table (7 branch vectors + an inline FIQ prologue; reset handler at 0x200). | LIVE | S44–S45; F102 (XHF-493) |

**Scope, stated once more, exactly:** volatile; **APP-dependent** (the running main application
supplies the hooks, the arming gate, and the USB stack); needs the `EnablePTPAP` file on the
card; **not a recovery route** — a camera with a broken main cannot be reached this way. The
chain's live grades are recorded on **XHF-13 (H12: CONFIRMED, scoped)** — its title has been
regraded to name both proven triggers (the card pop *and* the zero-pop k=1 `0x1008`).

**How we got here (the corrections that shaped this chain):** the composition milestone was
first graded too broadly — Failure **F64** (XHF-408) narrowed it to "host-chosen control
transfer to existing code"; the payload round then supplied the host-supplied bytes (F83).
Failure **F68** (XHF-428) reworded the cache-recipe claim to *sufficient* (necessity
unproven). Failure **F100** (XHF-495, S48) sealed the m2w wedge class as *a payload bug*
(`w45: ldr ip,[ip,#0x38]` — a one-nibble encoding error whose entry>1 path stored through a
destroyed base into a fault section, producing the data abort inside AllocNode with the VFS
lock held and the persistent-red LED, three times) — and produced the standing S4 emulation
gate. Failure **F105** (XHF-511, S63–S64) sealed the round-1a crash as *the m2s v5's
callee-saved clobber* (`r4/r5` loaded, never restored; the caller's post-hook
`str r3,[r4]` with `r4=1`, the store to address 1, the system-level USB death) — the strap
read was NOT implicated — and produced the standing ABI gates. Both fixes flew clean
afterwards (S49, S65).

---

## 3. H13 — cold recovery: the answer and its basis

In plain terms: the camera's own first-stage loader — the small program that runs before the
main application and decides what to boot — contains a rescue path by design. If the main
firmware is broken in any of the ways we could trace, the loader ends up looking for a file
called `D:\firmware.brn` on the card, and that file is exactly the firmware-update container
Fujifilm ships. The rescue path rewrites the application and the boot header from the card.
It never rewrites itself. This was found entirely by reading the firmware, was re-derived
independently, and has never been tried on the camera — deliberately, because the test itself
would put a flash writer one accident away from the owner's camera.

| # | The fact | Grade / BASIS | Record |
|---|---|---|---|
| 1 | **The cold-boot selection map.** The first stage's decision function `0x400009C4` runs six persistent `RawCBoot` records (`:RAWCBOOT0..5`) before the literal `:DEF_FW2` fallback; failures never retry and never try `:DEF_FW1`; a failed NAND reserved-header validation suppresses the automatic boot entirely; the monitor thread is created behind every path. Exactly one automatic volatile APP-independent route exists in the held first stage: a **non-`.brn`** file at a strap-supplied card name. | CONFIRMED / STATIC+VALIDATED | T-297 (@ `4040d39`, XHF-505) + validation (@ `6ee64f7`) -> **F104** (XHF-507); scoped negative corrected by **Failure F104** (XHF-508: a held writer of `0x10001300` exists at `0x40000240`, dispatched via the table word `0x400124D8` — cold-boot reachability UNKNOWN) |
| 2 | **The live strap values.** No key gate (the descriptor `0x100040B4..B8` = all zero: the boot callback registers unconditionally; the "skip load FW" button path is inert on this unit); no strap filename (`0x100040B9..C3` = all NUL: the default name `D:\firmware.brn`, the `.brn` class); no skip force (`0x10004054` bit 7 clear); `0x10001300 = 0x12345678` — **the expected normal-boot value**: the loader stub's `dest==0x40000000` handoff lands in the APP's resident code, so the APP's own gate copy runs (the owner's correction, S66; the UPD's `0x88888888` store executes only when the UPD is itself the incoming main — why it is never seen on a normal boot); `0x10001304 = 0x01`. | CONFIRMED / LIVE (the values) | T-300's session (S65, take two, @ `5414ea7`); T-299 (@ `c0fdd89`) + validation (79 checks), XHF-509 |
| 3 | **Reachability.** Every traced way the installed main can be broken reaches the card path (`0x40000D0C`) on a cold boot: checksum mismatch, size 0, read error, record garbage all return to the chain, which exhausts; a bad NAND RSV header suppresses the automatic boot **without any boot attempt** and is the most direct route; the media dispatch has **no conditional after the boot attempt** (all four arms `b 0x40000D04`, itself a load — the fall-through is the only continuation). The one honest exception: a crash inside the *running* APP has no fall-through (both images carry their own A32 vector table at `0x40000000`) — recovery then depends on a reset (watchdog/handler), UNKNOWN. | CONFIRMED / STATIC+VALIDATED | T-302 (XHF-513, @ `c1b2110`) + validation (@ `0cf3b02`, 308 checks, no claim fails) -> **F105** (XHF-514); the recovery matrix rows re-derived end to end |
| 4 | **The accepted format.** The card ISP accepts **exactly the `FPUPDATE.DAT` container**: `SUNP`/`ICAT BURN FILE` + `HDR 1/2/3` magics + an additive word-sum over `[0, hdr[0x10])` that must be 0 (the LE-assembled tail word) + a storage-type gate + two size-fit checks. **No signature, MAC or hash consumer on the path** (the pool census — filtered and unfiltered — contains no APP crypto entry). All four owner-supplied containers already satisfy the gate **as-is**. Rejection returns before any write-shaped call and lands in the reboot block. | CONFIRMED / STATIC+VALIDATED | T-302 + validation (V2/V3/V4) -> F105 |
| 5 | **What it writes.** Firmware1 = the container's `[0x1C,0x24)` section (**the APP**, bit-for-bit — its SHA equals the extracted APP slice) -> device image 0 (op 3 -> header `+0x1C/+0x42/+0x44`); Firmware2 absent in all four containers -> kept; plus the NAND header repair, resources + both FAT volumes, rawC, DRAM parameters, and card `?:/IBACKUP` backups. **No write is sourced from the loader region `[0x200,0xA2C00)` — the ISP never rewrites the first stage.** | CONFIRMED / STATIC+VALIDATED | T-302 + validation (V5/V6/V7) -> F105 |
| 6 | **Dependencies + the asymmetry.** The recovery path needs the first stage (never ISP-written), the boot ROM's media selection (unheld), the NAND RSV header (which the ISP itself rewrites), and the card controller. The asymmetry that makes H13 work: a corrupted RSV header is **itself** a route to the card path, so an interrupted ISP can lose the *automatic* boot but not the recovery path. | CONFIRMED (structural) / STATIC+VALIDATED | T-302 + validation (V1/V9) -> F105 |


> **Correction note (2026-12-04, per the owner's item-D direction; Failure F107 / XHF-521, upheld by
> T-310 XHF-526):** row 2's parenthetical -- "the default name `D:\firmware.brn`, the `.brn` class" --
> carries the OVERTURNED routing model. With a blank strap name (this unit), the default file goes to
> the generic boot loader `0x4000F270`: a **volatile boot whose effects are UNKNOWN**, not the card
> ISP; the ISP route requires a strap-supplied name with a `.brn` extension and can reject a
> container after writing (F108 / XHF-522). Row 2's live values themselves stand; only the routing
> class is corrected. The row's body is preserved unchanged as the historical record.

**Why this is STATIC+VALIDATED and not live-tested — and why it should stay that way.** The
live test would require placing a `.brn` on the camera's card and tripping a boot into the
card path — i.e. deliberately arming the flash writer. The standing `.brn` rule (S5 below)
exists precisely because any boot that lands on the card path (a key gate tripped by
accident, a `:DEF_FW2` failure, the bit-7 force) would flash it. The static map answers the
*design* question completely; the live question ("does it work on this specific unit") is
only worth answering in a genuine repair scenario, with the owner's explicit decision, a
known-good container, and the `IBACKUP` consequences accepted.

**Proposed regrade for XHF-27 (H13), for the owner's approval** (its current title still
reads `UNKNOWN (T-032/T-033)`, which predates T-297/T-300/T-302):

> **H13: Independent cold recovery — the first stage's DESIGNED recovery path is CONFIRMED
> (STATIC+VALIDATED, F104/F105): every traced main-firmware failure reaches the `.brn` card
> ISP, which accepts the FPUPDATE.DAT container unchanged, rewrites the APP slot and the NAND
> RSV header, and never rewrites the first stage; a crash inside the running APP is the one
> exception (no fall-through — needs a reset, UNKNOWN). NOT live-tested by owner decision;
> the standing .brn rule forbids the test on this camera. Open: the boot ROM's selection
> (unheld), the RawCBoot records' content (device-side), and the :DEF_FW1-vs-:DEF_FW2
> runtime reading (PROVISIONAL).**

---

> **H13 CURRENT STATE — appended 2026-12-04, after the owner's item-C regrade.** This supersedes
> the "Proposed regrade" immediately above and the ISP-as-the-answer framing in §1 and the §3
> rows. The rows are preserved unchanged as the historical record. Grade today: **PROVISIONAL** —
> a static model, independently validated, never run on a camera. Not CONFIRMED.
>
> **The claim.** On this unit (blank strap name, T-300), a main-boot failure reaches the card
> path, and a non-empty `D:\firmware.brn` is opened, read whole, DMA-copied to `0x40000000`, and
> entered at **file offset `0x200`** with **no magic, length, checksum, signature or entry-field
> check**. The recovery image would therefore be the *raw main-application image*, not the
> `FPUPDATE.DAT` container: the stock 2.00 APP slice would **pass** the loader's conditions in
> the model. Evidence: `research/disassembly/T-308-f270-plainfile.md` (@ `9996f3f`) and
> `research/validation/T-309.md` (@ `9295561`); the third audit of the F107 routing is
> `research/audits/h13-c3b-third-audit-2026-12-04.md` (@ `fdfd9f9`); the bit-7 tension did not
> overturn the model (`research/disassembly/T-312-bit7.md` @ `8db00d8`,
> `research/validation/T-312.md` @ `f697f87`).
>
> **What is NOT established.** "Passes `0x4000F270`" is not "boots": what the APP does when
> started this way has not been analysed. Open: the heap bound (the image is 14.2 MiB),
> `blx 0xB34(base,size)` between the copy and the jump (UNKNOWN — outside both held slices, and
> it could veto only by not returning), the malloc/alignment assumptions, which core runs the
> handoff, and a fully quiesced interrupt controller at the jump.
>
> **Hazards.** The success path writes no flash. The **rejection** path is not inert: it runs RTC
> init (`0x40069374`) — a persistent RTC write, possibly a clock reset — behind a once-guard
> whose state is UNKNOWN (T-309 defect D-1). And the trigger file is a `.brn` on the card, so the
> standing rule still forbids the test: this is a genuine-repair-only, owner-decision route. The
> safe test bench named in the record is the UART monitor's `boot <file>`, which enters the same
> function.
>
> **The card ISP** remains a real mechanism (`research/disassembly/T-302-b-brn-recovery.md` +
> `research/validation/T-302.md`, F105): it accepts the `FPUPDATE.DAT` container unchanged,
> rewrites the APP slot and the NAND RSV header, and never rewrites the first stage. But it is
> **not automatic on this unit** (F107), it needs a strap-supplied `.brn` name, and it can reject
> a container *after* writing (F108).

---

## 4. The camera's memory and boot map

One table, consolidated. (Plain terms first: the camera's CPU sees memory through a
two-level translation table. We have read that table — both levels — live. The `0x40000000`
range is the running application, identity-mapped and executable; the `0x3F000000` window is
a small boot/sharing arena that holds the boot header, the DRAM-parameter bootstrap blob, and
the page tables themselves; physical address 0 is the boot ROM, visible at runtime only as
its vector table.)

| Region / fact | Content | Grade / BASIS | Record |
|---|---|---|---|
| **L1 (first-level) table** | 1024 identity sections (`VA==PA`, XN=0; the APP span `0x40000000-0x41FFFFFF` Normal WB, PL1 RW, executable); 1 page-table entry `L1[0x3F0] -> 0x3F006400`; 5 Device-MMIO sections at `L1[0x100..0x104]` = `0x10010417..0x10410417` (Shareable Device, XN=1, PXN=1 — the memory-controller region `0x10000000..0x10400000`, including the strap block's page); **no PA-0 mapping; nothing below `L1[0x10]`** (low VA faults). | CONFIRMED / LIVE | F99 (XHF-482), S38/S40; the `L1[0x100..0x104]` decode corrected by the owner (Failure F99, XHF-483); the "512 executable" parenthetical corrected (1024 XN=0) |
| **L2 at `0x3F006400`** (under `L1[0x3F0]`) | `L2[0..15]` all `0x3F005415` (the 64-KB Normal WB large page at `0x3F000000`, PL1 RW) + 240 faults; **zero entries map any PA outside `0x3F000000..0x3F010000`** — the H13 reachability answer extends through both TTBR0 levels. | CONFIRMED / LIVE | F101 (XHF-489), S42 item 2 |
| **The boot-ROM window table** (`0x3F006000`) | 16 entries, all `0x00005615` (large pages, base PA 0, PL1 RO) — the reset builder's PA-0 map, confirmed **still resident** at runtime; the gap to `0x3F006400` is the builder's zero fill. | CONFIRMED / LIVE | S42 item 2a; T-267's validated decode |
| **The `0x3F000000` window** | Page base: the inter-core IPC/shared-memory header (`"IPC-" 0x4950432D`, `0xABCDEF01`; the AMP mailbox overlay). `[0x3F000080, 0x3F000674)`: the **resident 0x674-byte bootstrap block** — the APP's own BSS blob (a DRAMPAR3V-format record + the DRAM-parameter executor's code library: `"PAR3"`/`"DRAM"` present), **written on every boot** by the loaded APP's own loader copying its image tail `[0x40E37C00, 0x40E38274)`; the page head carries the staged **NAND RSV header** (`'NAND RSV'`, `0xBEEF` at +8, `blkSize 0x40000`, image sizes at `+0x1C/+0x20`, the gate outputs `AD0/AD4/AD8 = 0x63600/0x71C2/0x200` — AD4 = the APP size in 512-B units, four boots identical). The staged payload `[0x3F000200, +0x6FA)` = **the container's DRAMPAR3V block** (the C4 checksum reproduces exactly under the firmware's own UXTH-truncated fold). Page tables at `0x3F004000`/`0x3F006400`; the five-word handoff record at `0x3F00D000`. | CONFIRMED / LIVE (residency, header, payload tail) + STATIC+VALIDATED (the writer, the field maps) | F90/F92 (XHF-454/462), F97 (XHF-476, S36 — written on every boot), F100 (XHF-487, S49 — the writer), F103 (XHF-498, S51–52), T-295 (XHF-502) + validation (@ `5e73585`); Failure F102/F103 record the two overturned readings on the way |
| **The payload placement area** | Object 1's mid-span `[0x40E4EF10, 0x40E4F0C0)` (layout B) — LIVE-PROVEN stable under the merged pop, the remount scan, and its own payload pop. (Layout A sat inside a live FS name-buffer write at `0x40E4EAB8` — the `USBSTR.TXT` work buffer, S30's ANOMALY; the sentinel object at `0x40E4ECE8`.) | CONFIRMED / LIVE | F87 (XHF-442, S32); F69 (XHF-431); Failure F71 (XHF-440, the long-name strcpy hazard) |
| **The strap block `[0x10004000,0x10004100)`** | Device MMIO (the `L1[0x100..0x104]` sections). Live values: `0x10004054 = 0x0100` (bit 8 set — read by nothing in either held image, written by nothing held; the never-read set is `{8,11,12,13,14,15}`); the key-gate descriptor all zero (no key gate); the filename all NUL (the default `D:\firmware.brn`); `0x10001300 = 0x12345678` (the APP's gate copy — the expected normal-boot value); `0x10001304 = 0x01`. | CONFIRMED / LIVE (values) + STATIC+VALIDATED (the censuses) | T-300 (S65); T-299 + validation; T-301 (XHF-512) + validation (@ `c58c185`) -> **F106** (XHF-515); Failure F106 (XHF-516) records the exact-set decoder defect, corrected |
| **PA 0 (the boot ROM, at runtime)** | The vector window: `0x0 B -> 0x200` (reset), UND `0x340`, SWI `0x350`, PABT `0x370`, DABT `0x380`, reserved `0x390`, IRQ `0x394`, the FIQ-inline prologue (`sub lr,lr,#4`) + the common handler `0x3B4`; **zeros through >= 0xC60** at steady state (the m4i invalidate-then-read eliminated the stale-cache hypothesis formally, live). The vector-table installer is **absent from every held input** (APP, UPD, zImage, the decompressed Linux Image, the Squashfs, the whole container) — the installer is the unheld boot ROM or its runtime construct. | CONFIRMED / LIVE (content) + STATIC+VALIDATED (the absence) | F102 (XHF-493, S44–45); S57 (H-c eliminated); T-296 (XHF-503, FAIL/UNREACHABLE — the early-cold-boot read does not return to the owner) |
| **The CPU (live-measured)** | **Cortex-A7** (MIDR `0x410FC075`: ARM, part 0xC07, rev 5); MPIDR `0x80000000` (CPU0 of a cluster); CPSR `0x6000001F` (System/PL1); SCTLR `0x20C5187D` (M/C/I on); CLIDR `0x0A200023` (separate L1 I/D, unified L2, LoC=2; LoUU=1 per the owner's field decode); CTR `0x84448003` (64-B D lines); TTBR0 `0x3F00404A`, TTBCR `0x21`, TTBR1 `0x00004002` (varying low byte), DACR 1, PRRR `0x00098AA4`, NMRR `0x44E048E0`, VBAR `0x40000000`, ACTLR `0x6040`, CONTEXTIDR 0. | CONFIRMED / LIVE | F86 (XHF-437), S31–S32 (14 of 15 registers byte-identical across two boots) |

---

## 5. Hazards and standing rules

Every way this camera can be made to write something persistent, and every way we found to
crash it — with the gates that now stand between us and a repeat.

**Persistent-write paths (all avoided; all behind the owner gate):**

| Hazard | What it is | Record |
|---|---|---|
| **`0x1025`** | The vendor trigger's full inventory (the risk that closed Phase-4 round 1): the COLDDATA save (rewrites `A:\RO_RES\COLDDATA.BIN` with whatever RAM holds, checksum re-stamped), `ResetUIDefaultSetting` (the UI-defaults reset — language/date/zones/TV + 41 fixed fields), and an RTC default write (2025-01-01). **Never constructed again after 11-30.** | S18–S20; Failure F63 (XHF-407); the settings inventory: T-237 (XHF-410, 104/0) |
| **`EnableTest.txt`** | `D:\EnableTest.txt` with nonzero size overrides the `DisableTest` flag (`CalibData+0x0A` of the reloaded COLDDATA) and routes power-on to the Clbt/test-mode arm; the calibration entry path attempts a factory-record write unconditionally (threshold 3 of 5 — the attempt is unconditional; persistence unresolved). Historical (T-058 dossier): the `.txt` + MOVIE + flash-ON + PLAY combination enters a main-app-dependent mode — **not** cold recovery. | T-207; frozen confirmed item 39 (T-061/T-062); `research/calibration/T-058-legacy-mode.md` (quarantined historical) |
| **`sys 37`** | The monitor's `sys 37 <n>` shell command stores the COLDDATA flag chain (`strh [CalibData+0x6A]`) — operator-issued, code-level PASS, never issued. | T-179 (43/0) |
| **The monitor's persistent commands** | `rsvfww/rsvset/nandpw/nander/sdw/sder/sdfww/emmcw/emmcIsp/spipw/spifww/write/fmt` — every one a NAND/SD/eMMC/SPI/filesystem write. The monitor console runs through the UART; **never reached, never issued.** | T-297 S4 (F104's table) |
| **The `.brn` card ISP** | The designed recovery path itself: `0x40001048 -> 0x4000FC70 -> 0x400172AC -> 0x40016F3C` — writes flash. **The standing rule (owner, 2026-12-03): the camera's SD card must NEVER hold any `*.brn` file** — the first stage's card path defaults to `D:\firmware.brn`, and any boot landing there flashes it. Every session driver carries the fail-closed pre-flight `.brn` guard (the PTP enumeration + a UTF-16 '.brn' scan) with the owner's card-state attestation as the authoritative half. | S61; F105; AGENTS.md |

**Crash / wedge classes and their causes:**

| Class | Cause | Record |
|---|---|---|
| The T-279 GetObject wedge | The camera wedged during a read-only post-sweep GetObject (the first hang of the program; the owner pulled the battery). **Cause UNKNOWN** — the owner's standing suspicion is a host-side protocol desync in the multi-packet data phase. **Standing rule:** every data-phase op is fully drained and verified; the first use of any data-phase op runs solo; no blind retries on a stall. | S37; Failure F98 (XHF-477); the rule: S41 item 3 |
| The m2w wedges (three) | **A payload bug**: `w45 = E59CC038` (`ldr ip,[ip,#0x38]` — one nibble wrong) sent the entry>1 copy through a destroyed base into a fault section, producing the data abort inside AllocNode with the VFS lock held and the persistent-red LED. Fixed; the S4 emulation gate born here. | S46–S48; Failure F100 (XHF-495) |
| The m2s round-1a crash | **The payload ABI bug**: the v5 m2s loaded callee-saved `r4/r5` and never restored them; the caller's post-hook `str r3,[r4]` with `r4=1` — the store to address 1, the system-level USB death. Fixed (scratch-only v6); the standing ABI gates born here. **The strap read was not implicated** — the device-read hazard stays untested, not refuted. | S63–S65; Failure F105 (XHF-511) |
| The long-name copy (layout hazard) | A filename work-buffer write (`USBSTR.TXT`) at `0x40E4EAB8` smashes payload code placed in layout A; the T-255 long-name `strcpy` fills object 0's 0x200-B buffer. Mitigated by layout B (proven stable) and short filenames during rounds. | S30; Failure F69/F71; T-255 |
| The reseat re-enumeration | Card-in drops and re-raises the USB connection; the reset-per-step driver pattern is immune. | S27 |

**The standing gates for any future payload** (all battery-enforced — 20 suites, all green at
the last build): the **S4 instruction-level emulation** of every request the session will
send plus a non-matching one, at the live address with the live entry registers; the **ABI
write-set gate** (a hook payload is a callee: preserve `r4-r11, sp`) with **sentinels asserted
unchanged on every emulated path**; **width matching** (the padded transport — 4-aligned
request lengths, the payload reads exactly the ACTUAL native bytes); the **`.brn` guard + the
owner's attestation**; **restore-verify + the strict free-head contract on every round**; the
**drain rule**; and the **owner's day-of go** with a pre-declared decode before any live
round. (S48 S4, S61, S64–S65.)

---

## 6. Owner-side state — what you hold and what to check

- **The COLDDATA backup:** `research/captures/colddata-backup-2026-12-02.bin` (0x400 bytes,
  SHA-256 `9657f8000efe79d4566f4060b142a4f8265cd6e0ee6959c3d37e7c997fbaf036`). This is the
  live RAM record captured through the `0x1027` window, checksum self-consistent (stored
  `0x4D` = computed). One caveat on the record: a future Clbt-mode save would stamp
  `+4/+6/+8` to `(2,0,6)` — the deterministic "version stamp" effect (T-211 S3.1 case 1) —
  so the backup documents the *pre-Clbt* state. The NAND file itself is a separate object
  (T-211's reload/save cycle).
- **The four `FPUPDATE.DAT` files are your recovery images.** Per F105 they are valid `.brn`
  inputs exactly as shipped (all four already pass the ISP's only content check). Keep them
  where they are — **never on this camera's card** (the standing rule). If the camera ever
  genuinely needs recovery, the design map says a card + the matching-version container +
  a boot that reaches the card path is Fujifilm's own service path — an owner decision for
  that day, with the `IBACKUP` backup stage as part of it.
- **The T-237 settings checklist** (`research/disassembly/T-237-setuppara-labels.md`): if a
  `0x1025` trigger ever fires again, it resets — `nLanguage=4` (Portuguese), `nDateStyle=1`
  (MDY), home/visit world-clock zones to 6, TV-out to NTSC, plus 41 fixed fields, the RTC to
  2025-01-01, and a COLDDATA save. The menu re-sets are all known; the language store is
  `B:\USER_RES\UISETUPO.BIN` (the menu's own fix path, proven durable).
- **The card rules:** `EnablePTPAP.txt` (2 bytes, `1\n`) at the root for any hook session;
  **no `.brn` file, ever**; short filenames during rounds (the long-name copy hazard).

---

## 7. What remains UNKNOWN, and why

| Unknown | Why it's open | The smallest decisive next experiment | Risk class |
|---|---|---|---|
| **The boot ROM** | Unheld. At runtime only the ~0x2C vector window is visible at PA 0 (zeros beyond through at least 0xC60); the vector-table installer is absent from every held input (T-296's searches over the APP/UPD/zImage/Image/Squashfs/whole container); its physical location is unknown. Static work on the held set is exhausted (the T-056 STOP decision; T-296's FAIL). | A boot-ROM image (hardware acquisition, owner-gated), or the UART boot log (hardware observation). Both behind their own gates. | Hardware |
| **The strap meanings** | Bit 8 of `0x10004054` (=1 live) has no consumer in either held image and no held writer (F106); strap-vs-boot-ROM-status-vs-reserved is not decidable from held bytes. The key-gate polarity is UNKNOWN (moot on this unit — the descriptor is zero). | The boot-ROM-image search for `0x10004054` accesses (static, once a ROM exists), or the owner-gated second LDRH in a different boot state: variance => status bit, invariance => strap/reserved. | Static-on-new-artifact / read-only live |
| **The RawCBoot records** | The 0x1000-B record area (six 0x2A0 records, magic `"RawCBoot"`) is device-side; T-299 found **no RAM-resident copy**, so a dump means calling the APP's own NAND driver from a payload — a new risk class. **ON HOLD** by the owner. | The static record-consumer trace (T-302's named follow-up: `0x4000F514..0x4000F9EC` + `RawCBootGet 0x4001C78C`) — resolves whether a record can name `:DEF_FW1` and select image 0. | Static (no device) |
| **`:DEF_FW1` vs `:DEF_FW2` on stock** | PROVISIONAL: the ISP writes the APP to image 0 (header `+0x1C`; op 4 returns `+0x1C` — matching T-293's captured header `+0x1C=0xE38400/+0x20=0`), so the literal `:DEF_FW2` fallback (size `+0x20`) would be size-0 on stock — the measured boot likely ran via a record naming `:DEF_FW1`. Not re-derived from the unheld record area. | The same static record-consumer trace. | Static |
| **The T-279 wedge** | A read-only probe wedged the camera once; the cause is UNKNOWN (the drain hypothesis is the standing suspicion, unproven). | Nothing live until a mechanism hypothesis exists; the drain rule governs any data-phase op in the meantime. | None taken |

---

## 8. Where a bug could have misled us — the next task's map

Not an audit: a map of which conclusions rest on what, so the next reader knows where
skepticism pays.

**(a) Live observations (the strongest anchors).** The counter increments and their
walk-pair accounting; the read-back-verified writes and restores; the CP15/L1/L2/PA-0/strap
captures (each checksum-verified from committed captures); the free-head contracts held on
every round. These do not depend on any decoder. Where a *static* prediction was then
confirmed live — SCTLR/TTBR0/TTBCR (S31 vs the T-218 static reading), `L1[0x3F0]` (F88 vs
the static chain), `L1[0x40E]` (measured == computed, S33), the free-head C4 prediction
(`0x40E62C70`, S40), the `n==2` deterministic count (T-283, 23 rounds), the strap decode's
pre-declared table (S65), the `0x12345678` two-writers prediction (S66) — the conclusion is
anchored twice over.

**(b) Static chains with independent validation.** The H13 map (F104/F105): two independent
decoder suites agree on every load-bearing word (the lead's spot-checks add a third on the
headline facts); the boot-selection map; the ISP format map; the NAND RSV header field map
(T-293 + validation, 226 checks). One narrow FAIL exists in this class's recent history
(T-301's exact sets — corrected, and the correction *strengthened* the headline).

**(c) Static negatives ("no writer / no caller / absent") — check the controls.** Every
current negative of consequence has a planted control that bites, but three were earned the
hard way: the "no writer of `0x10001300`" was FALSIFIED once (Failure F104 — a held writer
exists behind a table dispatch; the corrected claim is scoped); the T-301 consumption census
shipped a decoder bug (a MOVW aliased as TST — Failure F106) that the validator caught with
its own engine and 18 biting controls; the m2w "systematic unsafe class" was the lead's own
image (Failure F100). Standing rule for the next reader: **"no indexed caller" is never
"never called"** (the auto-boot chain has zero direct BL — it is invoked through a RAM
callback slot), and every "no writer" claim must name a search method that survives pool
indirection.

**(d) The shared tooling.** `scripts/analysis/xhalf.py` (the slice hash gate, the A32
decoders, `FunctionIndex`) and `scripts/analysis/locate.py` over
`research/tooling/firmware-2.00-app-index.json` (38.5% byte coverage; **direct BL/BLX(imm)
edges only**); the PROVISIONAL `VA = 0x40000000` mapping (live-anchored as noted); the
`tools/h12/sidc-payload.py` image family (the lineage pins fail closed — a hand-copied SHA
was once off by one character and the gate caught it). The validators deliberately do not
import the analyst tooling; every recent validation wrote its own decoders.

**Top 5 claims where a tooling bug would change a conclusion:**

1. **The `VA = 0x40000000` mapping** — every static address inherits it. Mitigation:
   live-anchored three ways (SCTLR/VBAR, the measured identity L1 map, the L1[0x40E]
   anchor). A bug here would relocate addresses, not conclusions about mechanisms.
2. **The census resolvers** (every "no writer/no consumer" negative). The demonstrated
   failure class is exactly T-301's MOVW alias; the current censuses carry controls, and the
   two independent engines agree — but any future census needs its own planted defects.
3. **The S4 emulator's fidelity** — the gates are *necessary, not sufficient* (S63's lesson:
   every offline gate passed and the live round still crashed; both crash causes were
   emulator-invisible payload defects). The emulator models the payload, not the device.
4. **The checksum/fold models** — the C4 fold chain (Failure F103: the UXTH truncation was
   dropped by three artifacts in a row before the validator's exhaustive proof caught it; the
   corrected fold reproduces the captured `0x9732/0x5859` exactly). Any future "recompute"
   must be validated against captured values, as T-295 did.
5. **The pinned-input discipline** — every script pins its inputs' SHA-256 and fails closed;
   the one hand-copied-pin incident proves the gate works. Keep it that way.

---

## 9. Next decisions for the owner (ranked)

| # | Decision | What it buys | Cost | Risk class |
|---|---|---|---|---|
| 1 | **The tooling audit** — an independent re-verification pass over `xhalf.py`'s decoders, the function index, and the address translation against the pinned bytes (plus the two corrected-analysis scripts' one-line fixes if edit permissions allow). | Retires S8's biggest residual: the shared-tooling layer under every static claim. | One analyst + one validator cycle, offline | None (no device) |
| 2 | **The boot-ROM location search** — the chipset/documentation line (iCatch V50A-family boot-media mapping, the FCC photos' board pads, public briefs): where the ROM lives and what selects it. | Names H13's one unheld dependency concretely; informs the UART decision. | One researcher cycle, offline | None |
| 3 | **The UART hardware decision** (yours, parked since S61) — the monitor console (`115200`) + the boot-ROM banner; per F105/T-302 it is *not* needed for the `.brn`-route H13 question, but it gates the monitor's `boot <file>` volatile route and would expose bit 8's producer. | The only direct view of the unheld boot ROM. | Opening the camera, pads, a logic analyzer | Physical (owner's hands) |
| 4 | **The optional RawCBoot record-consumer trace** (static) — decides whether the stock boot and the card ISP address the same slot (the `:DEF_FW1` PROVISIONAL). | Closes the last PROVISIONAL leg of the H13 map. | One analyst + validator cycle | None (no device) |
| — | **A pause** is always on the menu: the board is fully reconciled, the camera is stock, and every open question above has its next check named. | | | |

---

*Prepared by the research lead, 2026-12-04, from the records cited above; no new investigation
was performed and no claim was re-validated in producing this map. Evidence commits of the
most recent phase: `c1b2110` (T-302 analyst), `0cf3b02` (T-302 validation), `e49f6dd` (T-301
analyst), `c58c185` (T-301 validation), `fa9835d` (S66), `5414ea7` (S65), `67ee954` (S64).
The live-session log `research/runbooks/h12-live-session-log.md` S1–S66 is the primary
narrative record of the LIVE claims; the Linear board (team `XHF`) is the live registry.*
