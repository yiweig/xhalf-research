# Boot reversibility and recovery — lead decision memo (X half 2.00)

**Task:** T-102 (documentation and synthesis only). **Date:** 2026-11-14.
**Status:** decision memo. No new disassembly, no emulation, no REA, no extraction, no payload design,
no device / USB / serial / card interaction, no `findings/*`, task-board, Notion or prior-report edits,
and no consultation of `yiweig/fujifilm-firmware-playground`.

> **No physical work is authorized by this document.** It authorises no camera contact, no cable, no
> card write for on-device use, no NAND readback, no console tap, no firmware or media write, and no
> experiment of any kind. Where it names an observation, the observation is *not approved*; it is
> named so a future approval request, if any, can be evaluated against a stated question.

**Governing sources** (read in full for this memo; no byte was re-decoded here):

| Tag | Path | State at memo time |
|---|---|---|
| T-100 | `research/icatch/T-100-recovery-evidence-search.md` | commit `0405c10` |
| **T-101** | `research/validation/T-101-safety-review.md` — independent safety review; **§§A–H govern all risk language below** | working tree, uncommitted (lead to link its commit) |
| T-097 | `research/decisions/ram-execution-route-selection.md` | commit `6e91921` |
| T-086 | `research/decisions/h12-h13-evidence-state-2026-11-13.md` | commit `d0a05ef`; **narrowed by T-100** |
| CRS | `research/recovery/cold-recovery-surface.md` | as cited |
| T-064 | `research/icatch/T-064-early-boot-recovery.md` | **C2 and §0 Q4/Q5 narrowed by T-100 §4 (X1/X2)** |
| T-099 | `research/validation/T-099.md` | commit `ceeea50` lineage; EP3 binding PASS, enable untraced |

**Grades:** CONFIRMED / PROVISIONAL / UNKNOWN / FALSIFIED per `AGENTS.md`. `CONFIRMED (scoped)` is never a
universal negative. **Address convention:** `VA = 0x40000000 + slice_offset` is the PROVISIONAL link
mapping; UPD container absolute = `0x200 + offset`, APP = `0x8FE3D20 + offset`; all ranges are
`[start, end)`. Slices: UPD 666,112 B `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`;
APP 14,910,464 B `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`. No physical, MMU or
cacheability claim is implied by any VA.

**Answer in one paragraph.** The supplied package establishes two instruction-level execution
mechanisms and a great deal about what they *would* touch, but nothing about the stage that reloads
stock firmware at power-on. Every reversibility sentence therefore terminates in an artifact we do not
hold. T-100 adds one genuinely new fact — Fujifilm documents a power-on recovery state after a failed
update, and the updater we hold contains an iCatch Card-ISP engine with FW1 backup/restore — which
sharpens the shape of the H13 unknown without moving its grade. H12 and H13 both remain **UNKNOWN**,
no run is reversible, and offline work is justified only for four named, bounded items.

---

## Q1. What do we actually know about stock boot and restart behaviour?

Using T-101 §A's taxonomy. "Restart" is not one thing, and most of the record's over-reads come from
using the word without saying which row is meant.

| # | Row | Grade | Basis (as graded in T-101) |
|---|---|---|---|
| R1 | **Application restart** (ThreadX task / USB state machine returning to a known state) after the stub | **CONTRADICTED** | USB `blx r4` at `0x401ED154` sets `lr = 0x401ED158`, whose next word is `b .` (`0xEAFFFFFE`); the stub's push is never popped. The SD stub is the same shape: `blx r4` at `0x400124C0`, `b .` at `0x400124C4` (T-072 §5.2; T-073 §5). There is no return path on either executed path (T-101 A.1). |
| R1a | A host can re-arm the loader without a power-cycle | **UNSUPPORTED** | Arming (`bit7==0 && wLength!=0 → state 3`) is not re-reachable once the UI task never regains control; no report demonstrates a second run (T-101 A.1). |
| R2 | **CPU-only reset re-entering DRAM-resident bytes** | **SOUND as a hazard**; "reset restores stock" **CONTRADICTED on this row** | Both images are reset-entry images at `0x40000000` with their own vectors; VBAR `= 0x40000000`, shipped IRQ slot `0x40000014 → 0x400002E4`; reset sets `sp = 0x3F010000`, `TTBR0 = 0x3F00404A`. A CPU reset executes *whatever bytes the copy left there* (T-101 A.2; Findings #31/#36). |
| R2a | Severity of R2 | **Stronger than often stated** | The reset path is *inside* the overwritten window for any `size ≥ 0x20` (vector/IRQ slot) and `≥ 0x204` (the `0x40000200` block) — those are the *default* destination classes, not corner cases (T-101 A.2). |
| R3 | **Complete power cycle** | **UNKNOWN** | No earlier-stage bytes, no BootROM behaviour, no DRAM-power or storage-load evidence in any source. "DRAM is volatile" is necessary but not sufficient: reversibility needs a stage that *reloads* stock on the next power-on, and that half is wholly absent (T-101 A.3). |
| R4 | **Stock reload at power-on** (which stage loads the main image into DRAM?) | **UNKNOWN — the central missing citation** | T-086 §4.2: the artifacts "require an external predecessor but do not contain it"; no package field carries a load/entry address for any stage; `SP-Boot` sibling evidence is PROVISIONAL family-only and explicitly not probative for V50A (T-101 A.4). |
| R5 | **Recovery after a failed update** | **UNKNOWN** (internals) — but this is the row T-100 changes at the *documented-behaviour* level, below | T-101 A.5: zero instruction-level evidence; the `.brn` default (`byte[0x100040C1]==0` ⇒ extension `brn` ⇒ ISP flash fork) is the only update-adjacent behaviour with instruction support, and its failure mode is exactly what is unknown. |

**What "stock boot" is, statically.** Two peer reset-entry images linked at the same VA cannot be
co-resident; neither contains a transfer into the other. The container names HDR1, HDR2, main app,
`firstburn`, HDR3 and `DRAMPAR3V`, and **no slot names the updater**. That is why R4 is a missing
*artifact*, not a missing function trace (T-086 §4.2). The dual-core split (CPU0 ThreadX camera main,
CPU1 OpenWrt/Linux) is `confirmed.md` item 18; the stage *order* "BootROM → ThreadX → Linux" in CRS §1
is a **PROVISIONAL** structural inference from those two images, not an observation.

**What T-100 adds to R5 (new, and it matters).** The X-HF1 manual's *Firmware Updates* page links, in
its caution block, to a Fujifilm troubleshooting page whose second table is **"Error messages and
responses during recovery"** (T-100 C1, S1/S2; readable at
`https://fujifilm-dsc.com/en-int/manual/error_message_recovery/` — the `en/` URL returns 404). That
table documents a **power-on recovery state**, not a menu item: the remedy for the recoverable rows is
*"Install the update firmware on the memory card and turn on the power again."*

| # | Proposition | Grade |
|---|---|---|
| R6 | Fujifilm documents a post-failure power-on recovery state, and the X-HF1 manual links to it | **CONFIRMED** (document linkage) |
| R6a | The X half shows those exact screens / this page's models include FF240003 | **PROVISIONAL** (page names no models) |
| R6b | That state performs card presence + firmware identification + **model match** + thermal + battery checks and a write that can fail hard | **CONFIRMED as documented behaviour** (the "not for the camera concerned" row and the "did not complete successfully … authorized FUJIFILM service facility" row are content, not inference) |
| R6c | Which stage implements recovery, its entry condition, its key chord, and whether it survives corruption **of that stage** | **UNKNOWN** — the page states none of this; its own "cannot be restored" wording and its service-only row are the documented floor |

So R5 is now: *a failed application-image write is a documented, user-recoverable condition on the
bodies covered by that page; the mechanism behind it is unproven.* T-064's absolute ("no recovery path
is documented") is too strong and is superseded by T-100 §4 X1. H13's grade does **not** move: a
documented end-user power-on state is not a demonstrated pre-main selector, not a demonstrated
resident stage, and not a validated restore procedure (T-100 §5).

---

## Q2. What assumptions prevent establishing reversibility?

Condensed from T-101 §F (ranked blockers) and §G (minimum evidence set). Ranks are T-101's, kept
because the ordering is the substantive claim: a clean volatile chain does not compensate for a
missing reload stage.

| Rank | Blocker | Grade of the missing link | What would retire it |
|---|---|---|---|
| 1 | **No evidenced reload stage** (R3/R4) | UNKNOWN | Earlier-stage artifact containing a selector + load/validate path, independently validated (T-101 F1/G.1) |
| 2 | **One-shot trap + overwritten vectors** (R1/R2) | SOUND as hazard | A reset vector demonstrated outside the overwritten window, or per-reset-class behaviour from the Rank-1 artifact (F2/G.2) |
| 3 | **Gate-word second-order hazard** — see the box below | Survival UNKNOWN; writers CONFIRMED | Survival class of `0x10001300` across each reset class + this unit's straps (F3/G.3) |
| 4 | **Destination executability and I-coherency** (`0xB34`) | UNKNOWN | `0xB34` identity + CPU0 attributes for the window (F4/G.5) |
| 5 | **No provably-safe destination** (stub-buffer alias, source overlap, dirty-line discard, stale fetch) | UNKNOWN; not statically avoidable | Allocator/heap layout + DRAM bounds + never-executed-since-boot history (F5/G.4) |
| 6 | **No device-enforced bound** (unbounded `size` with 32-bit wraparound; MMIO destinations accepted; `bkpt` assert does not gate) | SOUND as hazard | Nothing available — requires an explicit bounded `{dst,size}` and operator discipline, not a device guarantee (F6/G.4) |
| 7 | **Delivery / enable / ordering** (controller EP3 enable untraced; host transport placement; 7/12/second-10 race while `state==6`) | UNKNOWN (device-side *binding* is PASS, T-099) | EP3-enable trace (offline) + approved observation; the race is host-sequencing, not statically excludable (F7) |
| 8 | **Persistent-write attempts cannot be transitively excluded** (COLDDATA at depth ≥3; `0x76` class; latent `vfsClose` flush; NAND/FTL/wear unsurveyed) | Attempts CONFIRMED/proven; success and wear UNKNOWN | FS-driver L2 survey + FTL read-path survey, or itemised accepted risk (F8/G.7) |
| 9 | **Cold recovery unavailable** (H13) | UNKNOWN | Same as Rank 1 — an unexpected persistent effect has no validated undo (F9/G.8) |
| 10 | **Per-unit state unknown** (straps, gate value, this camera's health) | UNKNOWN | Runtime strap/gate read via an approved channel; unit inspection (F10) |

**Gate word — the premise that had to be corrected.** The frozen ledger's "`0x10001300` is written by
neither image" (Findings #31; T-086 C1) is **CONTRADICTED** by T-095 §3.4 and re-verified by the T-101
§0 spot-check: APP stores `0x12345678` at `0x40000228`; UPD stores `0x88888888` at `0x40000240`
(conditional). Both use the same `MOV+ORR` base synthesis (`0x10001000 + 0x300`) and both run **after**
the stub's special case (`dst == 0x40000000`, which calls `0x40000200` first). Cold-boot *value*,
value *semantics*, and *survival across any reset class* all remain UNKNOWN; UPD reads the word twice
with opposite polarity and APP reads it zero times. Consequence, in both directions: if it survives, a
"volatile" run can arm a later flash attempt on the next UPD boot (default extension `brn` ⇒ ISP
flash); if it does not, the write is harmless. The record cannot tell which — and SD-auto's default
destination makes the special case unavoidable on that route (T-101 B.4; T-097 A8).

Two further corrections a summary must carry: the `0xB34` word is slice-specific (APP `0x00005791`,
UPD `0x93A0300C`) and must not be quoted as a both-image byte; and `0xB34` is UNKNOWN at runtime
either way. Also, the write's execution is conditional on *which bytes sit at `0x40000200`* when the
special case runs — a composition T-097 marks as **derived, not validated** (T-097 A8/B.1, §G).

**Alternative interpretation considered (the strongest one against this memo).** The optimistic
reading is that Fujifilm's documented power-on recovery state is implemented by exactly the kind of
resident card-ISP stage that M2 describes, so H13 is closer than the record admits: a recovery stage
exists, it ships in the updater we hold, and only the trigger is missing. That reading is not excluded
— T-100 §5 says as much — but it is not evidence: the updater is *delivered by* the update package,
the package is read by the installed main, and nothing in either slice shows the Card-ISP path running
before main or surviving its corruption. It also does not explain the documented service-only failure
row. It becomes the better reading on E1 or E2 evidence, not before.

**Two wording traps that this memo will not repeat.** (i) "Non-persistent" means *no storage write is
required by the chain*, not "harmless" (T-097 §B). (ii) "Restore" in T-094 §6 / CRS §5 means the UPD
startup **DRAM-parameter** copy (`DRAMPAR3V` staging vs `0x3F000200`), gated on `0x10001300 == 0`; it is
not firmware recovery (T-101 §0, E.12).

**The statement this memo adopts as its own:** *the absence of demonstrated persistent writes is not
evidence of reversibility.* A run whose only "undo" is a power cycle is relying on Rank 1 — the one
link nobody has evidence for — and on R2 not being triggered in the interim.

---

## Q3. What legitimate recovery mechanisms are documented?

| # | Mechanism | Grade | Scope and limits |
|---|---|---|---|
| M1 | **Fujifilm failed-update recovery state** — power on with the update firmware on the card; documented for the covered bodies and linked from the X-HF1 manual | **CONFIRMED as documentation; PROVISIONAL for this hardware; UNKNOWN internally** | User-level, failed-update scope only. No user-invokable entry (no key chord, no service mode, no ISP mode) is documented anywhere found. No stage identity, no entry condition, no statement that it survives corruption of its own stage (T-100 C1, §5). |
| M2 | **iCatch Card ISP engine inside the owned updater** — banners, `Card ISP Retry!` / `complete!` / `Error %d`, FW1 backup/restore and verify, DRAM-parameter verify, vendor requests `0x76–0x79` / `0xFD` | **CONFIRMED (strings, offsets) as the software half**; trigger and residency **UNKNOWN** | Artifact `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, SHA-256 `4bdcdb06…8976`. Decimal file offsets in the slice: 607883 `iCatch Card ISP Version [%s.%s]`; 608354 `***** Card ISP Retry! *****`; 610126 `***** Card ISP complete! *****`; 609998 `recover backup file %s failed.`; 610098 `restore FW1 checksum1 %04x`; 610187 `keep damaged FW1 checksum`; 607745 `backup file store to %c:`; 605531–605587 `Boot 1`…`Boot 4`. This is the software half of a self-healing update; it says nothing about what selects it at reset or whether it is resident outside `FPUPDATE.DAT` (T-100 C2). |
| M3 | **Sibling RunCam OEM reflash over USB boot tools** — bricked-camera recovery for iCatch cameras using the SPCA6350 driver, `E6_IDE`, `USB_Boot_setup` ("uboot burner"), host enumerating three devices | **CONFIRMED as a sibling source; NOT transferable** | SPCA6350/6530 generation only. No public document says V50A keeps an equivalent USB download mode, and the V50-class KX debug recipe is reported not to work on at least one V50 device (T-100 C4; T-064 X6). Manufacturer-side proof that *that* silicon exposes a host-driven boot download mode — not an X half capability. |
| M4 | **Calibration entry** (`0x405DD4F0 → BL 0x405DAA2C → 0x40518C10 → B 0x40125E4C → 0x4015B840`, `A:\RO_RES\COLDDATA.BIN`) | **NOT a recovery mechanism** | It lives in the main application, so it cannot run when main is broken; and it performs an **unconditional save attempt** with no skip-if-matching guard (status discarded; a failed load is ignored and the untouched buffer is still written). "Attempt" must never be shortened to "write": success, bytes changed and wear are all UNKNOWN (T-101 B.1). |
| M5 | **The shipping update flows** (SETUP menu; smartphone app) | **NOT recovery** | Both require a working main application, and rollback to a previous version is documented as impossible. Their failure mode is what M1 addresses (T-064 C2 as narrowed by T-100 X1). |

Adjacent documented behaviour worth recording but not a mechanism: Fujifilm's body-side integrity
rejection "NEW FIRMWARE IS BROKEN. TURN OFF THE CAMERA" (remedy: re-download), and the strings
`SPCA6500 V000`, `DRAM CODE`, `FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0`, `can't recovery`,
`backdoor image`, `BrokenFW` at the head of the main-app slice. The strings are **DETECTED only** —
their existence is not a mechanism, a caller or an effect (T-100 C3).

---

## Q4. What new evidence would materially change H12 or H13?

H12 = replacement-byte RAM execution (UNKNOWN). H13 = independent cold recovery (UNKNOWN). The rows
below are the only classes that can move an *edge*, as opposed to improving a description.

| # | Evidence | Approval / cost | Edge or hypothesis it moves | What result changes a grade | What result does not |
|---|---|---|---|---|---|
| E1 | **Earlier-stage / first-stage artifact**, or the V50-class **SDK "Programmer"/reflash manual** via iCatch NDA or a V50-based OEM bundle | Owner decision; zero device risk if a file exists | H13 Rank 1 / T-086 C1 / D7 / G.1–G.2; also H12 D2 and D13 (attributes, DRAM bounds) | A named stage that loads and (if any) validates stock main ⇒ C1 becomes PROVISIONAL/CONFIRMED and reversibility acquires a referent | More strings or a healthy-boot log; a NAND dump alone (still not a restore procedure, CRS §5) |
| E2 | **Card-ISP engine callers + residency trace** (offline, in-hand: does APP invoke it only for menu update, and is the engine a boot stage or a shipped utility?) | Offline; existing slices | H13 T-086 C2 / T-064 M1–M2; the question "resident and independent of installed main?" | Callers only inside the APP menu update ⇒ narrows M2 to utility (negative, still moves the picture); a pre-main caller ⇒ H13 edge advances | Merely finding the engine again (already CONFIRMED as bytes) |
| E3 | **EP3-enable trace** — `0x401B9718 → 0x401B9320 → 0x400562D4/0x4005626C` plus the `[0x10005000+0x8]`/`+0x300` writes | Offline; zero device risk | H12 Rank 7 / T-086 U6 / T-101 D3; controller enable is the last *device-side static* link (binding is already PASS, T-099) | A DIRECT enable write at configuration time ⇒ U6 delivery moves device-side to CONFIRMED; a decisive "set outside the slice" fires T-097 C9 trigger 2 | Any result on the enable does **not** establish host transport or ordering |
| E4 | **`0xB34` container search** — a component below `0x10000` with an I-cache/BPI maintenance sequence taking `(start,len)` | Offline; zero device risk | H12 U-P11 / Rank 4 / G.5, shared by both routes | A found component taking `(r0=start,r1=len)` ⇒ coherency precondition becomes instructable; absence is itself the decisive negative, and the precondition must then be *accepted*, not claimed | A near-miss (wrong operands, PC-relative) is not a hit; and a hit still does not prove the destination mapping is executable |
| E5 | **Passive boot observation** (owner-approved: power-on with a wrong-model/absent update file; UART tap if a pad is ever grounded) | **Physical — not authorized here**; Gate 2-class, non-zero risk | H13 *plausibility only*; also R6a (do the documented recovery screens appear on this device?) | Seeing a pre-menu recovery state on this device promotes R6a to CONFIRMED and bounds the stage picture | Cannot promote H13: a healthy-boot (or even a failure-message) observation does not show survival of a corrupt main, persistence, or a restore path (T-086 §8.1) |
| E6 | **FS-driver L2 + FTL bounded survey** | Offline; zero device risk | Rank 8 / G.7 risk accounting only | Narrows the latent `vfsClose` flush and the NAND `BLX` gadget (`r7=[r5,#0x2c]` from `0x400301D8(1)`) — or shows they are unresolvable | Moves no hypothesis grade; cannot quantify wear, which no audited path establishes (T-101 B.6) |

**What would move H12 but is *not* on this list:** any further function trace of the same two slices
without a specific edge above. T-086 §7's stop condition still applies, and T-101 §D confirms the
remaining gaps are artifact/protocol/electrical, not "another decompilation".

---

## Q5. Is further offline research justified, or diminishing returns?

Justified **only** for the four named items below, and only because each has a pre-declared falsifier
and a zero-device-risk path. Everything else in the record needs an artifact, an approval, or an
observation.

| # | Bounded offline item | Exit states (declare before starting) | Why it is still worth a task |
|---|---|---|---|
| O1 | **Card-ISP engine callers in APP + UPD** (T-100 §7 item 2; depth-1 direct census with explicit blind spots) | PASS (named caller set, classified pre-main vs menu-update) / FALSIFIED (no APP caller) / INCONCLUSIVE (indirect only) | It is the only question that can distinguish "resident recovery stage" from "shipped utility" inside bytes we already hold |
| O2 | **EP3-enable trace** `0x401B9718 → 0x401B9320 → 0x400562D4/0x4005626C` + `[0x10005000+0x8]`/`+0x300` writes | PASS (DIRECT enable fact) / FALSIFIED (enable set outside the package ⇒ C9 trigger 2) / INCONCLUSIVE | Closes the last device-side static link on the only externally accessible route (T-099 §6) |
| O3 | **`0xB34` container search** below `0x10000` | PASS (component with `(start,len)` maintenance) / FALSIFIED-AS-ABSENT (decisive negative) / INCONCLUSIVE | Shared precondition of both routes; a decisive negative converts an unknown into a stated accepted risk (T-097 Gate 1 item 2) |
| O4 | **`vfsClose` L2 / FTL bounded survey** (`0x400406FC → 0x4004B0C0 → [[file+0x264]+0x48]`, BLX `0x4004B14C`) | PASS (flush semantics bounded) / INCONCLUSIVE (driver behind double indirection) | Shrinks Rank 8 without touching hardware; must be published with its limits, not as "read-only established" (T-080 §9) |

**Stop rule.** These four are the entire offline scope. When each returns PASS, FALSIFIED or
INCONCLUSIVE, **offline research on boot reversibility ends** — no successor function trace, no
re-ranked variant of the same question, no re-census of the same slices. Work then waits on E1
(artifact/document), E2-residency evidence, or E5 (approved observation). This is a stop rule, not a
budget target: two items returning INCONCLUSIVE is a legitimate end state.

---

## Residual risk, and the only honest label for a future run

Without T-101 G.1–G.3 evidence — an identified reload stage, a per-reset-class taxonomy, and the gate
word's survival class plus this unit's straps — **no future run may be called reversible.** The
permitted description is:

> **"A volatile run with accepted risk."** Its reversibility is unknown: the only undo is a power
> cycle whose reload behaviour has never been identified (Rank 1), the stub has no return path, the
> next CPU reset re-enters whatever DRAM bytes the copy left (Rank 2), and the default destination
> writes a gate word whose survival is unknown (Rank 3). The owner accepts that residual risk in
> writing, item by item, or the run does not happen.

This is T-097 §C10's honest form as re-graded by T-101 E.4 — *not* "permissible, therefore
reversible". Any downstream text that extracts "permissible" without the residual-risk list is an
over-read of the record (T-101 E.4, E.11, E.14).

No physical work is authorized by this memo. No camera, cable, card, pad, probe, flash or NAND
operation is approved, and nothing here should be read as a procedure.

---

## Recommendation

Offline work has not reached zero value, but it has reached the point where only four named questions
can still change a decision, and every other open question is gated on an artifact or on physical
observation. One earlier-stage artifact would retire more uncertainty than any remaining function
trace, and two of the four offline items are cheap enough to close first. Fund O1–O4 as bounded,
falsifier-first tasks, request E1 through the owner in parallel, and do not reopen the hypothesis
grades until one of them returns.

**CONTINUE BOUNDED OFFLINE RESEARCH**
