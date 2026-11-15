# T-101 — Independent safety review: reversibility assumptions (X half 2.00)

**Task:** T-101, fresh attacker session (Muse Ember). **Mode:** adversarial assessment of
existing claims only. No new disassembly, no execution procedure, no payload design, no device/USB
interaction, no extraction, no Notion or `findings/*` writes. Sibling documentary search not read.
**Outputs (only):** this file. No test script (assessment task; byte spot-checks below were
read-only word reads, stated in §0).

## 0. Inputs, spot-checks, and reading rules

Sources read in full: `research/decisions/ram-execution-route-selection.md` (T-097),
`research/decisions/h12-h13-evidence-state-2026-11-13.md` (T-086),
`research/protocol/T-094-runtime-execution-requirements.md` (T-094, esp. risk class iv §8),
`research/validation/T-095.md`, `research/validation/T-080.md` (limitations),
`research/validation/T-071.md` / `T-077.md` / `T-082.md` / `T-099.md` (scopes),
`research/recovery/cold-recovery-surface.md`, `findings/confirmed.md` items 27–40 (frozen background).
Notion Confirmed Findings #41–#46 fetched read-only (titles/grades below); no Notion writes.
`research/decisions/future-usb-experiment-approval-proposal.md` was read only for §E phrase audit
(decision memo in the same directory; quoted where it makes a recovery claim).

Verdicts use the mandate scale: **SOUND** (evidence in the cited scope supports the wording),
**UNSUPPORTED** (no evidence in the cited scope), **CONTRADICTED** (evidence refutes the wording),
**UNKNOWN** (no evidence either way). A verdict attaches to a *wording in its scope*, not to a
report as a whole.

**Bounded spot-check (approved slices only, read-only).** Slice hashes re-verified before reading:
APP `80350bd2…1d923` (14,910,464 B), UPD `4bdcdb06…8976` (666,112 B) — both match
`findings/confirmed.md` items 12/16. Raw LE words read at `f = VA − 0x40000000`:

- APP `[0x200,0x230)` = `E3A00201 E3802A01 E3803C51 E3A01030 E5C31004 E3A0101F E5C01020
  E5C01021 E3051678 E3411234 E5821300 EA000041` — i.e. `mov r0,#0x10000000; orr …; movw/movt
  #0x12345678; str [r2,#0x300]` at `0x40000228`, with the `0x10005104 := 0x30` and
  `0x10000020/21 := 0x1F` stores in the same block. Matches T-095 §3.4 / T-094 §7 exactly.
- UPD `[0x200,0x248)` = `E3A00201 E3802A01 … E3081888 E3481888 E5821300 E12FFF1E` — same base
  synthesis, `movw/movt #0x88888888`, `str [r2,#0x300]` at `0x40000240`, conditional on
  preceding `tst/cmp/bne`. Matches T-095 §3.4.
- Both vector tables: 7× `B` + `E24EE004` FIQ stub (APP `EA0003AE…`, UPD `EA0000CE…`).
  Both images are DRAM-reset-entry images with their own vectors at `0x40000000` (item 31).
- APP word at slice offset `0xB34` = `0x00005791` (data, not code). UPD word at `0xB34` =
  `0x93A0300C`. The T-094/T-095 "`0xB34` resolves to data under the in-slice VA0 descriptor"
  claim is therefore APP-slice-specific in its cited value; the UPD-slice value differs because
  only one image is resident at VA 0 at a time. This does not rescue the claim — both values
  are outside neither-slice-executable form — but it must not be cited as a both-images byte
  (see A2/C notes). No further byte analysis was performed.

**Terminology warning for §E:** the word "restore" in T-094 §6 / cold-recovery-surface §5 means
the UPD startup *DRAM-parameter* copy (`DRAMPAR3V` staging vs `0x3F000200`), gated on
`0x10001300 == 0`. It is not firmware recovery. Any citation that strips that context is an
over-read (see E.12).

---

## A. Boot/reset behaviour taxonomy

### A.1 Application restart (ThreadX tasks / USB state machine returning to a known state)

| Item | Verdict | Evidence |
|---|---|---|
| After the stub's `blx r4`, control returns to the loader / APP | **CONTRADICTED** | T-094 §4.1/§5: `blx r4` at `0x401ED154` sets `lr = 0x401ED158`, next word `b .` (`0xEAFFFFFE`); stub push never popped. No return path exists on this path. |
| State byte `0x40D79B21` resets to 2 after state 6 | **CONTRADICTED** | T-077 §6 (guard at `0x401E1F18` returns without resetting state 6); T-097 §D Gate 3 ("nothing resets it (9× `#2`, 1× `#3`, 1× `#6`, no reset after 6)"). The only `#2` writer reachable from states 4/5 (`0x401E1F28`) is skipped when state is 6. |
| A host can re-arm the loader after a run without power-cycling | **UNSUPPORTED** | No in-slice path from post-stub state back to state 2/3. Arming (`bit7==0 && wLength!=0 → state 3`, T-095 §2.3) is not re-reachable if the UI task never regains control (stub trap + no return). No report demonstrates a second run. |
| ThreadX scheduler/wdtdog restarts the app on its own | **UNSUPPORTED** | No watchdog, supervisor, or task-restart call is traced on the loader path. T-071 §7 blind spots list `0x4018D2CC`/`0x401DF34C` state machines as untraced. |

**Adversarial note:** "application restart" is the *weakest* of the five taxonomy items and the
one most often smuggled in as a synonym for reset. Within the supplied bytes, the loader path is
one-shot: the only instruction after the branch is a self-trap. Any slide that says "the device
can just be reset" without specifying *which* reset (task, CPU, SoC, power) is UNSUPPORTED on
this row alone.

### A.2 Processor reset (CPU-only reset re-entering DRAM-resident bytes)

**Verdict: SOUND as a hazard; "reset restores stock" is CONTRADICTED on this row.**

- SOUND hazard: T-094 §7 ("the image carries its own reset and vector table … a CPU-only reset
  re-enters DRAM bytes a run may have overwritten"), T-094 §5 (VBAR `= 0x40000000`, shipped IRQ
  slot `0x40000014 → 0x400002E4`), Findings #31 (both images are reset-entry images at the same
  VA, cannot be co-resident), Findings #36 (reset sets `sp = 0x3F010000`, `TTBR0 = 0x3F00404A`).
  Under the provisional `PA = VA − 0x40000000` mapping the image is DRAM-resident, so a CPU
  reset that re-enters the low alias or VBAR executes *whatever bytes the DMA left there*.
- The hazard is *stronger* than T-094 §7 states in one detail: T-094 says the stub
  "performs real, in-image preparation" and the destination D-cache is covered, but the
  reset path itself is inside the overwritten window for any `size ≥ 0x20` (vector/IRQ slot)
  and `size ≥ 0x204` (special-case callee `0x40000200`). That is not a corner case — it is the
  default destination class (see C.1).
- T-094's "`0xB34` resolves to data" value (`0x00005791`) is APP-offset-specific (§0 spot-check);
  citing it as "the low window is data in both images" without the slice qualifier is
  **UNSUPPORTED as worded**. The operative unknown (identity of `0xB34` at runtime) stands either way.

### A.3 Complete power cycle

**Verdict: UNKNOWN. No report contains evidence about it.**

- No earlier-stage bytes, no BootROM behaviour, no DRAM power behaviour, no storage-load evidence
  is in any mandate source. T-094 §7 is explicit: "that a power-on/watchdog reset re-loads the
  stock APP from persistent storage … is a property of the earlier stage, which is in neither
  slice."
- Physical prior ("DRAM is volatile, so power-off clears it") is **not** cited as evidence in any
  report and does not answer the load-bearing question anyway: volatility of DRAM contents is
  necessary but not sufficient — reversibility additionally needs an earlier stage that *reloads*
  stock into DRAM on the next power-on. That second half is wholly absent.
- Cold-recovery-surface §4: the only cold-recovery-capable components are upstream of both OSes
  (RSV_Header/U-Boot_Env/U-Boot on NAND, BootROM) — "absent from FPUPDATE.DAT". §5: a NAND
  readback "is not an un-brick safety net by itself".

### A.4 Stock firmware reload at power-on (is DRAM reloaded from storage? which stage?)

**Verdict: UNKNOWN — the central missing loader-stage citation.**

- T-086 §4.2: "the artifacts require an external predecessor but do not contain it." T-086 C1/C2
  (UNKNOWN), cold-recovery-surface §4 (mtd0–mtd3 + BootROM unknown).
- The package names HDR1/HDR2/main app/`firstburn`/HDR3/`DRAMPAR3V` and "no slot names the
  updater" (T-086 §4.2; Findings #31). No field carries a load/entry address for any stage.
- Linux evidence does not fill this: cold-recovery-surface §3 rules out Linux-userspace levers
  (FALSIFIED as cold recovery), which is a *negative* about the wrong stage. It says nothing
  positive about which stage loads ThreadX into DRAM at power-on.
- The `SP-Boot` sibling evidence (T-086 C3, PROVISIONAL family-only, iCatch V37M 3.3 V/115200)
  is explicitly "not probative" for V50A (T-086 §4.3). Citing it as a reload stage for the X half
  is **UNSUPPORTED**.

### A.5 Recovery after a FAILED firmware update

**Verdict: UNKNOWN — zero evidence. Any stronger grade is UNSUPPORTED.**

- T-086 §6 item 3: "No write-back path has been validated, and deliberately corrupting main to
  test is prohibited." T-097 §E: "Restore-after-failed-volatile-run evidence? None."
  Cold-recovery-surface §5: restore needs "a separately established, executable restoration
  procedure that works without intact main firmware" — i.e. the procedure itself is the blocker,
  not just the baseline bytes.
- Note the asymmetry the record does establish: a *failed* (interrupted) update is not the same
  event as a *failed RAM run*. The record contains no evidence about either, but the .brn
  default (T-095 §3.2: default extension `brn` selects ISP flash) means an *attempted* update
  path is the only update-adjacent behaviour with instruction-level support — and its failure
  mode is exactly what is unknown.

### A.6 Places that say or imply "reset restores stock" without a loader-stage citation

Every occurrence found in the mandate sources, graded:

| # | Location | Wording | Verdict |
|---|---|---|---|
| 1 | T-097 §C10 (p.258) | "**The residual risk being accepted:** 'a reset returns the device to stock firmware' is an **assumption** about an earlier stage we do not hold" | **SOUND as a flagged assumption; UNSUPPORTED as a property.** Correctly labelled, but see E.4: the surrounding "H12-before-H13 is permissible only with…" framing converts a flagged assumption into a decision permission. |
| 2 | T-097 §C10 (p.251) | H12 experiments need "…and **a reset that returns the device to stock**" (as part of the *definition* of needed reversibility) | **SOUND as a requirements definition; UNSUPPORTED as a satisfiable-by-our-experiment claim.** The definition is right; nothing in the record satisfies it. |
| 3 | T-097 §E (p.331) | "'power-on reloads stock from flash' is an **assumption about an earlier stage**" | **SOUND.** Explicitly flagged, with T-086 C6 citation. |
| 4 | T-097 §F (p.376) | "any experiment whose reversibility rests on the unproven assumption that reset reloads stock firmware — unless the owner accepts that residual risk in writing" | **SOUND.** The strongest anti-overclaim sentence in the decision memos. |
| 5 | T-094 §7 + §8(iv) item 8 | ""Reset re-runs the stock images" **must stay an assumption**" / ""reset reloads stock firmware" **remains an assumption**" | **SOUND.** Correctly graded NOT ESTABLISHED in the verdict table (§0). |
| 6 | T-094 §0 verdict table | "A RAM-only run is safely recoverable after reset \| **NOT ESTABLISHED**" | **SOUND.** The single best-graded reset sentence in the investigator record. |
| 7 | Future-USB-proposal §6 item 2 | "Recovery would be an ordinary power cycle; that expectation **is an assumption** about an earlier stage (not evidenced)" | **SOUND as flagged.** Still an assumption doing load-bearing work in a risk list (see E.5). |
| 8 | Future-USB-proposal §8 | "Could not establish … that any RAM-only run is reversible" | **SOUND.** |

**Net on A.6:** no mandate source asserts "reset restores stock" as an evidenced fact, and three
sources flag it as an assumption in so many words. The vulnerability is therefore not an outright
overclaim — it is *re-use*: any downstream summary that repeats items 1/2/7 without the flag
converts UNSUPPORTED into a de facto safety claim. The lead should treat any future citation of
"reset" without the taxonomy in A.1–A.5 as presumptively over-read. Separately, the frozen ledger
still carries the false conversational implication via item 31's "no write to `0x10001300`"
(which fed the "gate is reset-clean" intuition) — that premise is CONTRADICTED (see B.4).

---

## B. Persistent side-effects inventory

Reading rule: "proven non-persistent" requires a *positive* silence proof within a stated scope;
"proven attempted" requires an instruction-level storage call; everything else is "genuinely unknown".

### B.1 COLDDATA unconditional save attempt on calibration entry

**Verdict: SOUND as "attempt certain, persistence UNKNOWN" (threshold 3 of 5).**

- Finding #39 (T-061/T-062): entry `0x405DD4F0` → initializer `BL 0x405DAA2C` →
  `BL 0x40518C10` at `0x405DAD44` → tail `B 0x40125E4C` → `0x4015B840` (open-like `0x20`,
  0x400-byte transfer, close-like; status discarded) on `A:\RO_RES\COLDDATA.BIN`. No
  skip-if-matching guard; failed load is ignored and the (untouched) buffer is still written.
- T-095 §2.2 *corrects* the citation: at depth-1 the calibration function has **0** save-helper
  calls; the save is depth ≥3 via tail stub. Any report that cites T-092's table as "depth-1
  YES for calibration" is **CONTRADICTED by the validator**. The attempt survives; the depth
  attribution does not.
- Thresholds 4–5 (write succeeds / persistent byte changes) are UNRESOLVED at the VFS/FAT layer
  (Finding #39). "Unconditional attempt" must never be shortened to "unconditional write".
- Avoidability: **SOUND (scoped).** Non-calibration mode-4 sites have 0 save-helper calls at
  depth-1 and 0 at depth-2 over-approximation (T-095 §2.2). But the same paragraph limits
  "only" to its scope: transitive/indirect/DMA writes at depth ≥3 are *not* excluded. An
  unscoped "personality-4 selection never writes" is **UNSUPPORTED**; the scoped version is SOUND.
- `clbt` (6 depth-1 `BL 0x40125E4C`) and `Deb_System` sibling case (1) are **proven attempted**
  (T-095 §2.2). They are avoidable by path choice only in the sense that those *entries* can be
  avoided — if the operator's UI/console state reaches them, the attempt is unconditional.

### B.2 Vendor-0x76 storage-terminal class

**Verdict: SOUND (storage-terminal); the volatile-only variant is CONTRADICTED.**

- Finding #30 (T-040/T-042): every traced continuation of subcommands `0x78`/`0x84` ends in raw
  device write `0x40035DDC` or VFS write `0x40010330`; no control transfer into the payload.
  T-086 U9 grades the volatile-only variant FALSIFIED, storage-terminal CONFIRMED.
- Scope limit that a safety argument must keep: this is a *named class* (`0x76`), not "the USB
  family". T-086 §3.2 explicitly forbids citing it as "USB has no execution route". Conversely,
  a safety argument must not cite the `0x4F1`/`0x4F7` bounded negative (T-071 §7) as covering
  `0x76` — different handler family, different window. Cross-citation either way is UNSUPPORTED.
- Persistence (does the write succeed / reach which physical medium) remains UNKNOWN
  (Finding #30; Findings #34/#35 narrow to controller-level aliasing, not to observed persistence).

### B.3 `vfsClose` pre-existing-dirty flush (latent)

**Verdict: UNKNOWN (latent); SOUND as a stated limitation.**

- T-080 §7 L2: chain `0x400406FC → 0x4004B0C0 → [[file+0x264]+0x48]` (BLX at `0x4004B14C`)
  verified; whether the FS-driver close flushes *pre-existing* dirty metadata "cannot be decided
  without surveying the FS drivers". "Nothing on the plain boot path dirties a buffer."
- This is genuinely unknown, not proven non-persistent: the flush target is a runtime FS-driver
  method behind a double indirection. T-080 correctly grades L2 INCONCLUSIVE and requires the
  "READ-ONLY PATH ESTABLISHED **WITH LIMITATIONS**" wording to carry it. Any summary that drops
  L2 and keeps only "READ-ONLY PATH ESTABLISHED" is **UNSUPPORTED as worded** (T-080 §9 rejects
  exactly that reading).
- Latent vs live: the boot path itself does not dirty a buffer, so a *first* boot on a clean FS
  has no demonstrated flush. A boot *after* an earlier write (cache still dirty) is the exposed
  case — and "earlier write" is precisely what a prior experiment could have caused. The hazard
  is therefore *self-referential* and cannot be retired by noting the boot path is clean.

### B.4 Gate word `0x10001300` writers and survival

| Sub-item | Verdict | Evidence |
|---|---|---|
| "Written by neither image" (T-093 §1.2/§4.1/§4.2; T-041 via Findings #31; T-086 C1/§4.2) | **CONTRADICTED** | T-095 §3.4 FAIL: APP `0x40000228 := 0x12345678`, UPD `0x40000240 := 0x88888888` (conditional), both via `MOV+ORR` base synthesis (`0x10001000 + 0x300`). Confirmed by §0 spot-check. T-093's literal-only census missed the ORR class — validator-side test defect, now superseded. |
| Writers run only after stub special-case (`dst == 0x40000000`) | **SOUND** | T-095 §3.4; T-097 A8: "`blx 0x40000200` iff `dst==0x40000000`". Neither writer invokes UPD (direct-edge claim stays PASS). |
| Cold-boot value of `[0x10001300]` | **UNKNOWN** | T-095 §3.4: "cold-boot gate value and strap bytes remain unknown". Post-stub writers do not supply the reset value. |
| Survival across CPU reset / SoC reset / power cycle | **UNKNOWN** | T-094 §7: "their survival across reset … UNKNOWN". T-097 A8(i): "Survival across reset UNKNOWN". No report traces whether `0x10001300` is DRAM, SoC pin-state, or retained register across any reset class. |
| Effect on the events it gates *if* it survives | **UNSUPPORTED as a prediction; SOUND as a conditional hazard** | T-095 §7: a non-zero gate "strengthens the later `.brn` hazard" *if* the same SoC state persists (next UPD boot takes card path → default `brn` → ISP flash attempt). The conditional is SOUND; the antecedent (persistence) is UNKNOWN, so the prediction is UNSUPPORTED. Same for T-094 §7 "suppresses that restore **if** the same SoC state persists". |
| UPD `0x88888888` value semantics | **UNKNOWN** | Only the store is proven. No reader in either slice tests for `0x88888888` specifically (both UPD reads test zero/non-zero with opposite polarity, T-095 §3.3). Value meaning is UNSUPPORTED. |
| APP `0x12345678` value semantics | **UNKNOWN** | Same: only the store is proven. APP reads `0x10001300` zero times (T-095 §3.4) — the value is tested nowhere in APP. |

**Adversarial consequence:** the gate word breaks the "RAM-only ⇒ no second-order persistent
effect" syllogism in *both* directions. If it persists, a volatile run can arm a future flash
attempt (persistent write one boot later). If it does not persist, the write is harmless. The
record cannot tell which — and the *default* SD-auto destination (`0x40000000`) forces the
special case, so the exposed case is the default case on that route. T-097 A8 marks this
"unavoidable" for SD-auto. That is SOUND.

**Stale-ledger action needed (lead-only):** Findings #31 (frozen) and T-086 C1/§4.2 still state
"no writer / neither image writes it". T-095 §6 requires that wording be struck before promotion
and T-097 §0 already applies the correction. Any safety argument citing Findings #31 or T-086
§4.2 for gate cleanliness is citing a CONTRADICTED premise.

### B.5 Mode-4 session state byte mutations

**Verdict: SOUND that the mutations are volatile-RAM stores; UNKNOWN across every reset class.**

- State byte `0x40D79B21`: 11 LDR-literal refs, writers `#2` (9×), `#3` (`0x401E19B0`),
  `#6` (`0x401E1DA0`) — T-077 §5, T-082 §3. Inexactly "9×/1×/1×" in T-097 Gate 3 vs T-082's
  "11 stores (9× `#2`, 1× `#3`, 1× `#6`)" vs T-077's older "9 stores" — the discrepancy is
  counting method (T-077 omitted two distant `#2` stores at `0x401E182C/183C`, classified in
  T-077 §5 addendum), not a contradiction on the `#6` uniqueness. All three agree: exactly one
  `#6` writer, none resets after 6.
- Index byte `0x40FC7B8C`: **5 proven STRB writers**, not 1 (T-082 §1 FAIL on T-081). Setter
  `0x401B9FFC`, iterating `0x401B9364/9374/9398`, USB-callback `0x401DF904` (`1/2` only).
  Net effect of the iterating function restores the original; transient values are observable
  to concurrent dispatch (T-082 §1). No additional writer writes `0` on reachable paths
  (T-082 §2) — so slot-0 selection is not silently broken, but "idx = map[mode]" unscoped is
  CONTRADICTED.
- Busy byte `[0x40FD0D4C]`, vendor bytes `0x40FD0CF0+0x1D`, handoff `+0x28/+0x2C/+0x3C`
  (incl. the `+0x3C` zero-default *write-back*, T-094 §2), `0x70` buffer zero-fill,
  `0x4F3` `0x3E00`-byte zero-fill at `0x3F000200` (T-097 Gate 3): all instruction-level proven,
  all to DRAM/MMIO. **Non-persistence across power cycle is SOUND by DRAM volatility physics
  (unsealed in the record but uncontroversial); persistence across CPU-only reset is UNKNOWN**
  (DRAM self-refresh / retained state untraced). No report distinguishes these two, and the
  distinction is load-bearing for A.2.
- `0x10005104` wrapper tweak (`0x40055E88(1)`) vs special-case `0x10005104 := 0x30`: same
  register touched by two paths (T-094 §7). Effect and survival both UNKNOWN.

### B.6 NAND/eMMC wear from any audited path

**Verdict: UNKNOWN — no report addresses it.**

- T-080 §5: NAND handler `0x4002CC34` does `malloc(0x4000) → BLX r7` (`r7 = [r5,#0x2c]` from
  `0x400301D8(1)`) — "not statically resolved". T-080 §11: "vendor FTL repair-on-read and FS-layer
  behaviour are not surveyed". A "read" at the API level can still program (FTL GC, bad-block
  remap, journal replay) at the medium level. The record proves *no direct BL to a write helper*;
  it does not prove *no medium-level write*. Conflating the two is UNSUPPORTED.
- Wear (erase-cycle consumption, retention impact) is never quantified for any path, including
  the proven-attempt paths in B.1/B.2. Even a "successful" calibration or `0x76` write has
  unknown wear consequence. A reversibility claim that counts only *logical* persistence and
  ignores wear is incomplete by construction.
- The one bounded wear-adjacent fact: T-080 strap-independence (valid straps `0x00/0x20/0x40/0x80/
  0xA0/0xC0` all resolve to header reads) — SOUND for *which driver runs*, silent on wear.

**B summary table**

| Effect | Proven non-persistent? | Proven attempted? | Genuinely unknown? |
|---|---|---|---|
| COLDDATA (calibration/clbt/Deb_System) | No | **Yes** (attempt) | Success / bytes changed / wear |
| `0x76` class | No | **Yes** (storage-terminal) | Success / medium / wear |
| `0x4F1`/`0x4F7` chain (bounded window) | SOUND scoped (no storage primitive in window) | No | Transitive/indirect/DMA at depth ≥3 |
| SD plain-file `boot` path | SOUND scoped "WITH LIMITATIONS" (T-080) | No | L2 flush, NAND BLX, FTL, init-block writes (SD-auto) |
| `.brn` ISP flash (SD-auto default) | No | **Yes** (attempt certain) | Success / persistence (PROVISIONAL) |
| `vfsClose` flush | No | No (latent) | **Unknown** |
| Gate `0x10001300` / `0x10005104` / `0x10000020-21` | No | **Yes** (stores proven) | Survival / effect |
| Mode-4 RAM mutations | SOUND for power cycle only | Yes (stores proven) | CPU-reset survival |
| NAND/eMMC wear (any path) | No | No | **Unknown** |

---

## C. Memory-corruption / resource-overlap hazards

Sources: T-094 §7 (H1–H10) with T-095 §4 corrections, T-097 §E, T-086 §2.2/§3.2, T-077 §7,
T-071 §4. "Avoidable by parameter choice (statically)" means: a different host/operator-supplied
`{dst, size}` avoids the hazard *provably from the supplied bytes alone*, without runtime state.
Where the safe parameter depends on unknown runtime state (allocator address, DRAM bounds, dirty
lines), the hazard is **not** statically avoidable even if a lucky parameter would avoid it.

| # | Hazard | Verdict on the hazard itself | Inherent vs avoidable (statically) |
|---|---|---|---|
| H1a | Destination = running image base `0x40000000` (default; SD-auto fixed) overwrites vectors, reset code, handlers, rodata | **SOUND** (T-094 §7: VBAR = image base; IRQ slot in window for `size ≥ 0x20`; DMA before special-case check) | **Inherent for SD-auto** (caller fixes `r1=0 → 0x40000000`, T-097 A8). **Avoidable for USB only by choosing `dst ≠ 0x40000000`** — but the APP image is 14,910,464 B, so "≠ base" still overwrites the running image unless the chosen window is proven free. The record proves no free window. So: the *specific* `0x40000000` hazard is avoidable; image-overwrite *in general* is not statically avoidable. |
| H1b | Vector table in copy window | **SOUND** (T-094 H1) | Same as H1a. Any exception after the copy vectors into attacker bytes. IRQs are re-enabled at entry (T-094 §5), so the window is live immediately. |
| H4 | Page table at `0x3F004000` (`TTBR0 = 0x3F00404A`, in-window `[0x3F004000,0x3F008000)`) | **SOUND as hazard** (T-094 H4; Findings #36) | **Avoidable by `dst` choice** *if* the chosen `dst+size` provably excludes that window from bytes alone (it does — the window is a static address). Corrupting translation "affects the very fetch of the destination" (T-094) — a self-defeating copy, not a clean failure. |
| H2 | Stub self-overwrite mid-copy (`dst` aliases the 0x10000 stub buffer `[buf,buf+0x800)`) | **SOUND as hazard; buffer address UNKNOWN** (T-094 H2/H7) | **Not statically avoidable.** Stub buffer address comes from `malloc(0x10000)` at `0x401E15A0` (Finding #33) with allocator config at `0x40E4AEB8` *beyond the slice*. T-097 A8(v) marks it UNKNOWN. Choosing a `dst` "far from the buffer" proves nothing without the buffer address. This is the strongest C-row argument against any static safety claim. |
| H8 | DMA into MMIO ranges (`0x10003xxx` DMA/NAND, `0x10005xxx` USB, `0x10000xxx` clock/strap) | **SOUND that the check accepts it** (assert-shaped, T-094 §2/§8(ii)); **UNSUPPORTED that the engine can reach MMIO** (T-094 §7: "whether the DMA engine can write MMIO at all is UNKNOWN") | **Partially avoidable:** choosing a known-DRAM `dst` avoids MMIO. But the DRAM bounds themselves are UNKNOWN (only bound claimed is strap `u8[0x10015872]&0x1F`, T-094 §8(iii) item 5). So static avoidability is conditional on an unknown bound. |
| H10 | Unbounded `size` with 32-bit wraparound, 1 MiB chunks, no total cap | **SOUND** (T-094 §4.2/§7; T-071 §4: `size` is host u32, never bounded) | **Inherent to the mechanism.** The device imposes no cap; only host discipline bounds it. A wraparound does not fail — it wraps and continues ascending. Not statically avoidable *by the device*; avoidable only by operator choice, which is not an evidence-backed guarantee. |
| H11 | Pre-DMA D-invalidate discards dirty aliased data (`c7,c6,1` over `[align64(dst),align64(dst+size))`) before DMA starts | **SOUND** (T-094 §4.3; T-095 §4.1 PASS; sweep coverage >`0x60000` unestablished — T-094 §4.3 caveat PASS) | **Inherent to the mechanism** (step (2) always runs before the DMA). Avoidable only if `dst` provably has no dirty lines — i.e. never-used-since-boot memory, which is a runtime-history property, not a static address property. Also note the inverse: for `size > 0x60000` even the invalidate coverage per line is unestablished, so *neither* "always discards" nor "always covers" is proven at large sizes. |
| H12 | Event-class race: type-7/12/second-type-10 while `state==6` boots a partial receive | **SOUND** (T-077 §7.1: `table[7]=table[10]=table[12]=0x401BA0AC`; producers at `0x401DF7F4`/`0x401DF994`/`0x401DFAB4`; T-082 §6 producer scope) | **Avoidable only by host/event sequencing** (emit no other events while `state==6` before completion). The producers are USB-driver callbacks, not purely host-controlled, and the boot body "ignores the message payload and re-reads `+0x28/+0x2C/+0x3C`" (T-086 §3.2). No static evidence excludes an interleaved event. A host that *intends* to race is indistinguishable from a host that *accidentally* races until after the copy. |
| H3/H5/H6 | Staging `0x3F000000–0x3F004000`, handoff `0x3F00D000`, exception stacks `0x3F00F000–0x3F010000` overwrite | **SOUND** (T-094 H3/H5/H6) | **Avoidable by `dst` choice** from static addresses (windows are known constants), *given* a `dst` known to exclude them. IRQs enabled at entry (T-094 §5) makes H6 load-bearing: "an exception with corrupted stacks is unrecoverable". |
| H9 | Destination overlaps source (`pispBuf`) | **SOUND** (T-094 H9: no overlap test; copy order undefined in chunk) | Avoidable by `dst` choice only if `pispBuf` address is known — it is host-influenced (`payload[0]`) and the loader struct address is static but the *value* is runtime. Not statically avoidable. |
| H13 | Destination I-cache staleness (`0xB34` unknown; zero CP15 in stub/wrapper/UPD stub) | **SOUND as unknown** (T-094 §4.3; T-095 §4.2 PASS) | **Not avoidable by parameter alone.** Choosing a never-executed-since-boot `dst` *converts the unknown into an accepted risk* (T-097 B.1) — it does not prove coherency. Stale execution is worse than no execution for safety analysis: the device may run *old* bytes while the operator believes new bytes ran. |
| H14 | `bkpt` assert path: log + `bkpt` then fall through to same epilogue; `bkpt` routing UNKNOWN | **SOUND** (T-094 §4.3/§2; Finding #37) | **Inherent.** Every assert failure (misaligned, `<0x40000000`, over-limit) diagnoses and *still uses* the destination. No parameter choice makes the check gating. |

**Cross-route asymmetry (restated because it decides C):** T-097 A5+A8 §"The destinations are not
symmetric" is **SOUND** — USB's `dst` is host-chosen (special case, gate write, self-overwrite
avoidable *in principle*), SD-auto's is fixed at `0x40000000` (all unavoidable). Adversarial
qualifier: "avoidable in principle" requires knowing a safe `dst` exists and is identifiable.
H2/H9/H11/H13 show that no such provably-safe `dst` is identifiable from the supplied bytes.
The asymmetry is real but both sides of it fail the static-avoidability test for different rows.

---

## D. Static-vs-device gap list (never touched hardware)

Each gap names the smallest observation class that would retire it. "Static" = answerable from
bytes already held; "protocol" = needs a host/device exchange; "electrical" = needs physical
measurement; "artifact" = needs a new file; "failure-path" = needs a prohibited destructive test.

| # | Load-bearing claim | Status in record | Observation class needed |
|---|---|---|---|
| D1 | Host bulk bytes are delivered to `pispBuf` | **INCONCLUSIVE** (T-071 §8b; T-099 §4: CONTROL-stage placement "unchanged by S1–S3") | Protocol capture of a real exchange (owner-approved) or host-side artifact proving WriteFile lands on EP3 OUT on this device. Static endpoint binding (F46) closes the *device-side* half only. |
| D2 | Destination is executable (`pbaseBuf` mapped, non-XN, cacheable, coherent) | **UNKNOWN** (T-094 §4.3; T-086 U7/S11; T-099 §4) | Runtime MMU/cache observation via an already-permitted channel, or earlier-stage artifact containing CPU0 PRRR/NMRR + page-table builder. No static trace closes it (T-086 §7). |
| D3 | Controller enables EP3 OUT at SET_CONFIGURATION time | **UNKNOWN** (T-099 §4/§6: "not traced to an instruction"; proposed path `0x401B9718 → 0x401B9320 → 0x400562D4/0x4005626C` untraced) | Static trace (offline, zero device risk) — the cheapest gap in this list. Until traced, D1 cannot be retired even with a capture. |
| D4 | Personality 4 is selected on a real unit by a non-writing path (passive attach) | **PROVISIONAL-hopeful** (T-097 A9/C1; T-095 §2.2: only `0x405C88C4` has a verified direct caller; `UIMode_CameraStart` bit UNK, invoker unresolved) | Passive USB capture (Gate 2) — *or* static resolution of the `[r5+8]` personality source (T-082 §10). A capture tests reachability, not the loader. |
| D5 | Strap bytes on this unit (`[0x100040B9,0x100040C4)`, media strap `[0x10000058]&0xE0`, board straps) | **UNKNOWN** (T-093 S-P4; T-080 §7 strap-independence is for *valid* straps, not this unit's) | Runtime read of the strap words at updater entry (T-093 §7) via an existing observation channel, or board-level electrical read. No channel currently exists (T-097 A12). |
| D6 | `[0x10001300]` cold-boot value and required polarity | **UNKNOWN** (T-095 §3.3 opposing polarity verified; value unknown) | Same runtime read as D5. Offline proxy only: invoker of `[0x400A3A6C+0xC]` boot-record callback `0x40000888` (T-097 A12) — static, does not supply the value. |
| D7 | Pre-main selector (which stage loads UPD/APP into DRAM at power-on; does it validate?) | **UNKNOWN, absent artifact** (T-086 C1; Findings #31) | Artifact (BootROM/first-stage/U-Boot/NAND mtd0–mtd3) or failure-path observation (prohibited). No static path exists in the package. |
| D8 | Console pad / level / baud for SD-console | **UNKNOWN pad** (T-097 A1/A11; T-085/T-089 pin-mux absent) | Hardware identification (photograph-grounded pad + level measurement) + static pin-mux target. No route without it. |
| D9 | Storage persistence (thresholds 4–5 for COLDDATA; `0x76` write success; FTL behaviour) | **UNKNOWN** (Finding #39; T-080 §11) | VFS/FAT runtime survey (static, FS-driver layer) for the attempt side; observed write + readback for the success side (needs a device exchange, i.e. D1-class). |
| D10 | DMA-engine MMIO reachability; `bkpt` routing; runtime vector-table patching | **UNKNOWN** (T-094 H8, §8(ii)–(iii)) | Earlier-stage artifact (DMA window / exception table owner) or runtime observation under a controlled destination probe (D1-class). Not answerable from the two slices. |
| D11 | Allocator heap base / stub-buffer address (for H2 non-aliasing) | **UNKNOWN** (T-094 H7; allocator config beyond slice) | Runtime heap observation or allocator-config artifact. Static H2 retirement is impossible without it. |
| D12 | Runtime constants (chunk unit `[0x40E4E818+4]`, PIO/DMA selector `[0x40D64E64+2]`, busy byte, `[0x40FD0D4C]` gate) | **UNKNOWN values** (T-071 §8a conditions; T-099 §5: "not needed for S1–S3", needed for delivery) | Runtime read via permitted channel. S1–S3 deliberately do not need them (T-099 §5) — a reversibility argument does. |
| D13 | DRAM bounds / physical map (for choosing a provably-safe `dst`) | **UNKNOWN** (only candidate bound is the strap byte, T-094 §8(iii); `VA = 0x40000000+f` is PROVISIONAL, no physical claim) | Artifact (DRAM-size strap semantics + memory map from an earlier stage) or runtime probe. Every "choose a safe dst" sentence in the record implicitly needs this. |
| D14 | Health of the *specific* camera (is its main intact? is its storage worn?) | **UNKNOWN** | The record analyses *a* firmware image, not *a* unit. Any per-unit safety claim additionally needs unit state. No report addresses this. |

**Pattern:** the gaps are not uniformly "needs hardware". D3 is the only top-ranked gap that is
purely static and zero-risk (T-099 §6). D4/D7/D8 are artifact/hardware gaps. D1/D2/D9 are
protocol/runtime gaps. A plan that treats "all gaps need a device" as a reason to connect a
device is therefore **UNSUPPORTED for D3**, and a plan that treats "D3 is static" as licence to
skip D1/D2/D7 is equally UNSUPPORTED.

**Notion Findings #41–#46 cross-check (read-only fetch).** #41 ("host delivery and ordering
unestablished"), #42 ("persistence unresolved"), #44 (type-10-triggered ordering, scoped), #46
("static device-side binding; runtime delivery remains UNKNOWN" per T-099 §4) all carry their
uncertainty in the title — **SOUND**. #45 (UART0 transport, pads/voltage/rate unknown) is
similarly scoped — **SOUND**. None of the six titles claims reversibility, recovery, or safety.
The frozen-ledger counterparts (items 39–40 wording) are likewise scoped — **SOUND** — *except*
the item-31 premise they inherit on the gate (see B.4), which is CONTRADICTED and now lives
only in the frozen text.

---

## E. Recovery-conclusions audit (phrase-by-phrase)

Search terms: `recover`, `reversib`, `safe`, `restore`, `rollback`, `reset restores/returns/reloads`,
`power-on reload`, `cold-boot`, `read-only`, `non-persistent`, `no persistent`. Graded against the
evidence *in the same report's stated scope*.

| # | Claim (report §) | Grade | Reason |
|---|---|---|---|
| E.1 | T-094 §0: "A RAM-only run is safely recoverable after reset — **NOT ESTABLISHED**" + §7 "can leave the device … where the next reset re-enters corrupted DRAM (no cold recovery)" | **SOUND** | The correct grade with the correct mechanism. The benchmark for this audit. |
| E.2 | T-086 §§1/4/9: H12 **UNKNOWN**, H13 **UNKNOWN**; §8.1 "a normal boot log cannot prove broken-main independence" (FALSIFIED as inference, C6) | **SOUND** | No overclaim; the refusal to grade from adjacency ("not advanced by adjacency or by prose", p.4) is the reason D-gaps remain open. |
| E.3 | T-097 §E: "Any independent-recovery reveal? **No** … Restore-after-failed-volatile-run evidence? **None**" + A10 "**FALSIFIED** as independent" (USB needs main) | **SOUND** | Both negatives are scoped (USB route; these artifacts). FALSIFIED here means "this route without main", not "recovery impossible" — and T-097 keeps that scope. |
| E.4 | T-097 §C10: "H12-before-H13 is **permissible only with** the residual-risk list … stated to the owner as accepted risk … and STOP conditions" | **SOUND as a risk-acceptance decision; UNSUPPORTED as a safety finding.** | The paragraph *defines* needed reversibility as including "a reset that returns the device to stock" (p.251), then accepts that the reset property is an assumption (p.258). That is an owner-risk decision, correctly labelled — but the word "permissible" must never be quoted as evidence that the reset property holds. Any downstream use as "T-097 found it permissible, therefore reversible" is an over-read. This is the highest-risk sentence in the decision memos precisely because it is honest in-line and misleading when extracted. |
| E.5 | Future-USB-proposal §6.2 / §5.5 / §8: "Recovery would be an ordinary power cycle; **assumption**" / "'writes nothing persistent' is a **bounded negative, not a proof**" / "Could not establish … reversible" | **SOUND** | Exemplary hedging. §6.2's saving grace is that the assumption is named in the same sentence as the recovery expectation. |
| E.6 | T-080 §9: "**READ-ONLY PATH ESTABLISHED WITH LIMITATIONS**" + explicit rejection of the unqualified reading | **SOUND** | The limitations (L2, NAND BLX, bypass, strap) travel with the verdict in the promotable text itself, which is why §B.3 grades dropped-L2 summaries UNSUPPORTED rather than T-080. |
| E.7 | T-071 §7: "No persistent write reachable in traced windows — **PASS (bounded negative)**" + §11 promotable text ends "NOT confirmed: … execution safety" | **SOUND** | Bounded window is named; delivery/ordering/executability explicitly unconfirmed in the same paragraph. |
| E.8 | T-099 §§4/7: endpoint binding CONFIRMED "device-side half"; "runtime delivery remains UNKNOWN"; end-to-end "still UNKNOWN" | **SOUND** | The report's central discipline (see D1/D3). Its correction that EP6 is beyond `wTotalLength` (T-099 §1) is a *narrowing* of T-098 — SOUND. |
| E.9 | Cold-recovery-surface §3: "every Linux-visible 'recovery' structure assumes the device already boots … **no cold-recovery path**" (FALSIFIED as cold recovery, T-086 C4) | **SOUND (scoped).** | Bounded filesystem inspection (T-075). FALSIFIED applies to *Linux-subsystem levers*, not to cold recovery in general. Unscoped reuse ("H13 falsified") is UNSUPPORTED — and neither source makes that claim. |
| E.10 | Cold-recovery-surface §5: NAND readback "**is not an un-brick safety net by itself** … requires a separately established … restoration procedure" | **SOUND** | The sentence most often likely to be skipped in a summary. Retain verbatim in any acquisition proposal. |
| E.11 | T-097 A7 (SD-console): "**None required** — CONFIRMED (scoped) per T-080 §9's four limitations" | **SOUND as scoped.** | The scope is carried in the same cell. A summary that keeps "None required" and drops "scoped … four limitations" converts SOUND → UNSUPPORTED. |
| E.12 | T-094 §6 "UPD startup **restore task**" / cold-recovery-surface §5 "restore baseline" / T-097 A8 ".brn hazard" | **SOUND, with a terminology collision warning.** | "Restore" means DRAM-param copy in the first case and a *candidate* baseline (explicitly not a procedure) in the second. Neither is firmware recovery. The collision is nobody's error in-line; it becomes a hazard only under extraction. |
| E.13 | T-086 C1/§4.2 + Findings #31: gate "read but **not written** by either image" / "no write … found" | **CONTRADICTED** (T-095 §3.4 FAIL; §0 spot-check). | The only outright CONTRADICTED recovery-adjacent premise in the mandate sources. T-095 §6 orders the wording struck; T-097 §0 already applies it. Frozen ledger retains it — citation of Findings #31 for any gate-cleanliness argument is now a citation of a falsified premise. |
| E.14 | T-077 §10 headline "**ORDERING ESTABLISHED**" | **SOUND only in the narrowed form; UNSUPPORTED unqualified.** | T-077 §7 itself grades it NARROWED PASS (type-10-triggered path only; 7/12 race + runtime idx remain). T-082 §9 supplies the corrected promotable paragraph. Citing the headline without §7 is an over-read, flagged by the validator. |
| E.15 | T-093 "written by neither image" / T-081 "only store / single writer / all five installed" / T-082 §1/§4/§6 | **CONTRADICTED as blanket; SOUND as narrowed.** | Validators already failed these (T-095 §3.4, T-082 §§1/4/6). Pattern worth naming: every CONTRADICTED item in the record is a *universal-negative* ("neither/only/all") later narrowed by a wider census class. Any future safety argument phrased as a universal negative should be presumed to need re-census. |
| E.16 | Any "safe" / "non-persistent" unqualified use (T-097 §B header "first demonstrated **non-persistent** execution"; T-097 §E "supposedly non-persistent experiments") | **SOUND in context (both are explicitly defined/qualified).** | T-097 §B defines "non-persistent" as "no storage write is required by the chain; it does not mean 'harmless' (A8)" — SOUND. §E's "supposedly" does the same work. The danger is purely extractive (see E.4). |
| E.17 | T-082 §6 / T-077 §7: mid-session change "stalls, not early-copies" (fail direction) | **SOUND** as the *copy* direction; **UNSUPPORTED** as a *safety* conclusion. | A stall at state 6 with state already written and `+0x28/+0x2C/+0x3C` already stored is not a restoration of prior state — it is a wedged loader. "Does not copy early" must not be read as "returns to stock". |

**E-net:** the decision memos (T-086, T-097, future-USB-proposal) contain no unflagged
"reset restores stock"/"reversible"/"safe" assertion. The two real overclaim risks are
*extractive* (E.4, E.11, E.14 headlines quoted without their scopes) and *inherited*
(E.13 frozen premise). Both are live because the frozen ledger is still citable background.

---

## F. Consolidated: assumptions that block a reversibility claim (ranked by consequence)

**Rank 1 — No evidenced reload stage (A.3/A.4).** Every reversibility sentence ultimately needs
"after X, the device boots stock". The record has no stage that does X, for any X. Until an
earlier-stage artifact or failure-path evidence exists, *any* reversibility claim is UNSUPPORTED
regardless of how clean the volatile chain is. *Evidence that would retire it:* BootROM/
first-stage/U-Boot bytes (owner-supplied file, zero device risk) containing the selector and a
load/validate path for the main image, independently validated — plus, separately, a validated
restore procedure (cold-recovery-surface §5). A healthy-boot log does not retire it (T-086 §8.1).

**Rank 2 — One-shot trap + overwritten vectors (A.1/A.2, C/H1).** The branch has no return
(`b .`), VBAR and the IRQ slot are inside the default copy window, and CPU-reset re-entry
executes DRAM bytes. Even a *perfect* volatile run leaves the next CPU reset undefined.
*Evidence:* a demonstrated reset vector outside the overwritten window, or a reset-class
taxonomy (CPU vs SoC vs power) with per-class reload behaviour from the Rank-1 artifact.

**Rank 3 — Second-order persistent effect via the gate word (B.4).** Default-destination runs
write `0x10001300 ≠ 0`; if that survives, the next UPD boot takes the card path whose default
is a flash attempt. Volatile → persistent via time. *Evidence:* survival class of `0x10001300`
across each reset class (artifact or runtime read), plus the `.brn` default on this unit (D5/D6).

**Rank 4 — Destination executability + I-coherency unknown (D2, C/H13).** The device may execute
stale bytes, fault, or execute new bytes — indistinguishable without observation. A "nothing
happened" outcome cannot distinguish "bytes never arrived" from "stale code ran" from "faulted
on corrupted stacks". *Evidence:* `0xB34` resolution from container/artifact evidence (T-094
§11) + CPU0 PRRR/NMRR and page-table attributes for the chosen window (artifact or runtime read).

**Rank 5 — No provably-safe destination is identifiable (C/H2/H9/H11/H13, D11/D13).** Stub-buffer
aliasing, source overlap, dirty-line discard, and stale-fetch all depend on unknown runtime
state. Parameter choice cannot retire them statically. *Evidence:* allocator/heap layout +
DRAM bounds + never-executed-since-boot history for the chosen window.

**Rank 6 — No device-enforced bound (C/H10/H8/H14).** Unbounded `size`, MMIO-accepting addresses,
assert-not-gating checks. Safety rests entirely on operator discipline. *Evidence:* none can
make the device enforce bounds; the requirement is an explicit, sized, bounded `{dst,size}`
statement with the target window proven against Ranks 4–5.

**Rank 7 — Delivery + enable + ordering unproven (D1/D3, C/H12).** Endpoint *declaration*
binding is CONFIRMED (F46) but controller *enable*, CONTROL-stage transport, and the 7/12 race
are open. "The bytes that executed are the bytes the host wrote" (T-097 C2) is UNSUPPORTED on
the USB route. *Evidence:* D3 static enable trace (zero-risk, do first) + approved protocol
observation for the rest.

**Rank 8 — Persistent-write attempts cannot be transitively excluded (B.1/B.2/B.3/B.6).** All
"no write" results are bounded-window/depth-scoped; FTL/wear unsurveyed; `vfsClose` latent.
*Evidence:* FS-driver-layer survey (L2) + NAND/FTL read-path survey + depth-≥3/indirect census
extension — or an explicit accepted-risk statement per item.

**Rank 9 — Cold recovery unavailable (H13 UNKNOWN).** Even if Ranks 1–8 were retired, an
*unexpected* persistent effect has no validated undo. *Evidence:* same as Rank 1.

**Rank 10 — Per-unit state unknown (D5/D6/D14).** Straps, gate value, and the specific camera's
health are unobserved. *Evidence:* runtime strap/gate read + unit inspection via existing
channels.

---

## G. Minimum evidence set before ANY future experiment could be called reversible

All items are evidence requirements, not procedure steps. Nothing here authorizes contact with
a device.

1. **Reload-stage citation:** an identified stage (artifact + validated instructions, or observed
   behaviour) that loads stock main into DRAM at power-on, named with its input (storage range)
   and its validation (if any). Without this, "reversible" is vocabulary without a referent.
2. **Reset taxonomy with per-class behaviour:** for each of application / CPU / SoC / power
   reset — what executes next, what DRAM/SoC state survives — from item 1 or observed behaviour.
   In particular: does any CPU-reset path re-enter overwritten bytes (A.2)?
3. **Gate-word survival + unit strap values:** `[0x10001300]` class + value, and
   `[0x100040B9,0x100040C4)` + media strap on *this* unit — or a proven argument that the
   experiment never takes the special case *and* never runs UPD afterwards.
4. **Bounded destination proof:** explicit `{dst, size}` with the window proven free of vectors,
   page table, stacks, handoff, staging, stub buffer, source, heap, and MMIO from static
   addresses + allocator/DRAM evidence (Ranks 4–5), never-executed-since-boot or I-coherency
   otherwise established.
5. **Executability basis:** `0xB34` identity/handling + CPU0 attributes for the window, or an
   explicit universal statement that the outcome is indistinguishable from stale execution and
   therefore not evidence of anything.
6. **Byte provenance:** device-side binding (have it, F46) + controller enable (D3) + transport
   placement/ordering (D1/H12) at a grade that supports "the bytes executed are the host's".
7. **Persistent-write accounting per item in §B:** COLDDATA/0x76 (path avoided, with scope),
   `vfsClose` (FS survey or dirty-cache state), NAND/FTL/wear (survey or accepted-risk), `.brn`
   (not taken, with strap evidence), gate/MMIO writes (not taken or survival-known).
8. **Undo:** a validated restore procedure that works without intact main — or an explicit
   owner-written acceptance, itemised per Rank, that no undo exists. "We will power-cycle" is
   not this item.

If items 1–3 are absent, the experiment may be *described* as "a volatile run with unknown
reversibility and accepted residual risk" (T-097 C10's honest form). It may not be *called*
reversible. That labelling distinction is the entire content of this review.

---

## H. Recommendation input to the lead

**Primary: continue offline only. Parallel: request artifact + seek manufacturer docs. Pause:
any device-connected step (including passive capture and any vendor-command work) until items
G.1–G.3 can at least be bounded.**

- **Continue offline (funded, zero device risk):** (i) D3 — the configuration-time EP3 enable
  trace (`0x401B9718 → 0x401B9320 → 0x400562D4/0x4005626C` + `[0x10005000+0x8/+0x300]` writes,
  per T-099 §6) — the last device-side static link, with a pre-declared falsifier; (ii) the
  container search for the `0xB34` component below `0x10000` (T-094 §11 / T-097 Gate 1 item 2);
  (iii) the FS-driver survey for L2 + the NAND/FTL read-path survey (B.3/B.6) — both are pure
  static work that shrink §B without touching hardware; (iv) strike/correct the E.13 premise in
  any live summary that cites Findings #31 or T-086 §4.2 (frozen ledger itself stays untouched).
- **Request artifact (owner decision, zero device risk if a file exists):** BootROM /
  first-stage / U-Boot image covering the pre-main selector (Rank 1). This is the only
  acquisition class that can retire G.1–G.2 without a prohibited failure-path test (T-086 §8
  Option B). A full NAND readback is a *physical* procedure (chip-off risk) and still needs a
  separately validated restore procedure — do not present it as a safety net (cold-recovery-
  surface §5).
- **Seek manufacturer docs (parallel, no approval needed):** V50A boot/recovery documentation
  (T-064 reports the public set exhausted; FCC exhibits permanently confidential). Sibling V37M
  `SP-Boot` material is a lead for questions, not an X-half answer (T-086 §4.3). Any doc
  response should be graded for V50A-specificity before it touches a grade.
- **Pause:** Gate-2-style passive capture and any Gate-4-directed work. The future-USB-proposal
  already grades its own recovery expectation as an assumption (§6.2) and its reversible claim
  as unestablishable (§8) — E.5 SOUND — but running it would still spend the assumption. The
  offline items above strictly dominate it: they close D3 and Rank-4/8 gaps that a capture
  cannot touch, at zero device risk. Revisit a capture proposal only after D3 + the `0xB34`
  search return, and only with G.1–G.3 stated as accepted risk in the owner approval (T-097
  §C10's honest form, not extracted as "permissible").

**Do not confuse this recommendation with T-097 §F (DUAL-TRACK, USB-primary).** T-101 concurs
with T-097's Gate-1 funding and its "explicitly not recommended" list (SD-auto attempt, console
plan, harmless-vendor-probe, assumption-based reversibility). T-101 diverges only in sequencing:
the artifact/manufacturer-doc track should *start* now, not wait for a C9 trigger, because Rank 1
blocks every downstream claim no matter how USB's endpoint work goes.

---

*Independent safety review complete. No firmware, finding, task-board, or Notion record was
edited. No execution procedure is designed or implied. Single best next step: §H offline item
(i) (D3 EP3-enable trace).*
