# Checkpoint 4 — 2026-12-11: the wedge mechanism CONFIRMED live; the read instrument PROVEN; the fix blocked on one owner decision

> **The handoff state of knowledge.** Self-contained for a fresh lead: what closed since
> [checkpoint 3](2026-12-06-checkpoint-3.md) (2026-12-06), what was eliminated or corrected,
> what is blocked, and the **one owner decision pending**. Every claim points to its
> authoritative record (GitHub for evidence, Linear team `XHF` for status). Nothing is armed;
> no go string is outstanding; the camera is stock.

## 1. The headline results (2026-12-06 → 2026-12-11)

1. **Finding F119 (CONFIRMED, live): the CodeSentry bus monitor is the code-address-write
   fence.** The T-371 R12-only round (the go `OWNER-GO-T371-R12`, 2026-12-11) captured the
   live configuration (`research/captures/t371-r12-2026-12-11.log`, the runbook S80):
   `[0x10015873]=0x03` (regions 0+1 enabled); **region 0 = the APP code
   `[0x40001820, 0x40D5EFD0)`** (DRAM-local base `0x1820` + size `0xD5D7B0`); region 1 = the
   low DRAM `[0x40000000, 0x40000950)`; the masks **w=`0x7FFF`, r=`0x0000`** are MONITOR
   masks (masters 0–14 write-watched, master 15 exempt; no reads watched — the read mask 0
   coexists with constant code fetches, which proves they are not allow-lists). The wedge
   address `0x4043B580` is INSIDE region 0; the hook window and the rank-2 descriptor area
   are OUTSIDE both. **The hit→hang delivery remains UNKNOWN** (the pre-declared residual).
   Record: XHF-608; the pipeline consistency note corrected by the owner: a flashed patch is
   unaffected because the boot loader copies the APP and THEN programs CodeSentry (ordering,
   T-364).
2. **The sink-logger code-patch class is CLOSED.** RAM writes to APP code trip the monitor
   (the whole S75–S77 elimination arc — the code-address store was the unique factor — is now
   explained at the configuration level). The m2s callee-saved class was refuted twice
   (statically + both clean 10-minute silent rounds); the memory-type/descriptor class was
   refuted by the held L1 map (identical descriptors for the code and window sections).
3. **The dispatch-structure state map (T-370, validated T-373):**
   `0x413B5B94` is a **generic current-view node pointer** (68 store sites; 52 view-advances;
   one classifier NULL-clear `PBMainMenuReturnToMain` + one conditional; no boot writer in
   the searched classes; **NULL in USB mode = "no active view"** — the owner's recorded
   interpretation). **Rank 2 (`0x413D2014`/`0x413D2180`) is the Bluetooth-pairing menu's
   descriptor** (each written exactly once by `CommBtPairMenuInit` on BT-menu entry;
   constant-index-0 Provia callbacks) — NOT a lever-review structure; a USB read of them is
   not meaningful. `0x404E40A8` is the fill's 27-word literal pool, not a dispatch table
   (correcting the T-344 framing). The persistent anchors are VALUE-only:
   `psViewEffect 0x40E65930` (`+7 nXFilterSelect`) and the **PB-info record `0x413DA2D4`
   (`+0x5E` the photo's film sim — F118's missing value's home)**. No persistent DRAW anchor
   (T-344's runtime-registration boundary stands). Records: XHF-604/XHF-607.
4. **The read instrument is live-proven.** The declared-table read payload class captured
   three live rounds (the T-367 re-run's R1; the T-371 R12 round) with the acceptance triple
   (counter-advanced + status + count) and the L1 full-word descriptor checks. The payload
   code `f0f7174b…` (344 B, table VA `0x40E4F068`) and the drivers (`dc974f3` full, `2703f56`
   R12-only) are the proven patterns; the tool is `tools/h12/sidc-payload.py` (SHA
   `5cc2c9b5…`). **The X114 lesson is standing:** the emulator harness must ground its fake
   memory in a primary dump (`research/captures/l1-map-complete.json`), never in values
   synthesized to satisfy the payload (Failure X114/XHF-602: 22/22 gates passed while the
   payload was unsatisfiable on-camera).
5. **The W-data branch is DECLINED (the owner, 2026-12-11):** with the rank-2 slots
   identified as the Bluetooth menu's, the same-value probe would only re-confirm F119.
   Record: XHF-597.
6. **The review-time-snapshot design (T-374) is validated-honest but leaning-DECLINED
   (T-375).** The decisive attack found **no held-byte evidence of a post-parse review
   open**: the SNAP2 candidate arm opens no file at all (193 functions, depth 8); the L2
   chain's one open PRECEDES the MakerNote parse; neither chain reaches the view push. The
   FS-open entry point therefore cannot see the post-parse review state — the design's only
   clean-success sub-case leans nonexistent (scoped leaning: the runtime-registered draw
   could hide an open behind an indirect call). The lead's pre-declared conditional
   recommends **DECLINE**. Records: XHF-609/XHF-610; the design
   `research/patches/T-374-review-snapshot-design.md` + the lead's risk analysis
   `research/patches/T-374-lead-risk-analysis.md` + the validation
   `research/validation/T-375.md`.

## 2. The standing rules added since checkpoint 3

- **The go-pinning rule (the owner, 2026-12-09; in AGENTS.md "The camera and live
  sessions"):** a go is pinned to exact payload and driver hashes, stated in the go or the
  session log before the first round; **ANY change to either after the go voids it,
  including host-side-only fixes** (stop, fix, validator re-confirmation, fresh go). The
  attempt-1 deviation is recorded honestly (runs 2–3 under the original go after two
  host-side fixes; no safety consequence; the runbook S78 dated note).
- **The fix requirements (the owner, 2026-12-11; recorded on F118/XHF-579, ahead of any fix
  work):** (i) any flashed patch executes ONLY in the lever-review path — never at boot,
  never on the path to the firmware-update menu (a bad patch must leave the camera bootable
  and reflashable; H13 does not cover a boot-time crash); (ii) the APP's boot-time integrity
  check (the backdoor verifier) stays valid — recomputed by the image-builder and
  independently re-verified by running that check over the built image.
- **The numbering-collision convention, applied twice:** when an owner message numbers a
  task with an already-used token ("T-362", "T-372"), the lead assigns the next unused number
  with a dated note (never renumber).
- **Tooling blind spots made concrete:** D1 (T-375) — the analysis index records multi-range
  functions only at their entry range, so "0 direct callers" in the index can be false in the
  slice (`FUN_4041AB6C` is the live example); "0 callers" is never proof of "never called".

## 3. THE ONE OWNER DECISION PENDING (nothing else is in flight)

**The T-374 disposition and the call-site route** (XHF-609's disposition record). The fix
(F118's shape: supply the missing value — the PB-info `+0x5E` value and the
`FUN_40561F64` conversion are both in hand) is **blocked on the review draw's call site**
(runtime-registered; no static call site; the manual discriminator was already performed
2026-12-07 and set the fix shape). The menu:

- **(a1)** a redesigned observation at the DRAW-DISPATCH entry (the T-363 data-pointer
  class: the view dispatch `[0x413B5B94] → [node+0x20] → blx` fires AT the draw,
  sidestepping the FS-open timing problem; still the armed-during-use class — a new design
  + risk analysis + validation before any decision);
- **(a2)** a targeted static pass on the review view's registration (the `FUN_4041AB6C` L2
  arm surfaced by T-375; the 8 unindexed `0x413B5B94` store sites from T-370;
  `SnapOneHold_Create`'s callers);
- **(a3)** the owner's other direction;
- **(b)** an override: accept the armed-during-use exposure for the diagnostics bundle alone
  (the lead's analysis judged that insufficient).

## 4. The live-session protocol state (for any future round)

- **Nothing armed; no go string outstanding** (the last go, `OWNER-GO-T371-R12`, completed
  2026-12-11). Every round restores and verifies the hook slot; the battery pull remains the
  wedge escape; a power cycle returns the camera to stock.
- **The proven instrument inventory:** the declared-table read payload (code
  `f0f7174b…`); the drivers in `scripts/disassembly/` (`t367_read_driver.py` — the R12-only
  variant at `2703f56` is the most recent live-proven pattern, NULL-hardened construction);
  the tool `tools/h12/sidc-payload.py` (SHA `5cc2c9b5…`); the proven spans (the ≤432 B
  install span at `0x40E4EF10`; the output area at `0x40E4EB00`; the hook slot block at
  window offset `0x124A`; the held L1 map `research/captures/l1-map-complete.json` as the
  descriptor authority).
- **Every live round requires:** the owner's go (pinned per §2) + the day-of attestation
  (no `.brn` of any name; `EnablePTPAP.txt` at the root; the owner at the camera; Image
  Capture/Photos quit; `icdd` stopped) + the `.brn` guard + the pins stated in the session
  log before the first round + **stop on any refusal or driver error** (no patch-and-re-run).
- **A new risk class is now on record:** armed-during-normal-use (the T-374 class) — the
  owner decides on any such round only after a design + a lead risk analysis + a validation.

## 5. Hypotheses eliminated or corrected since checkpoint 3

- The m2s callee-saved wedge class — REFUTED (twice: the static census + both clean silent
  10-minute rounds).
- The memory-type/L1-descriptor wedge class — REFUTED (identical descriptors for the code
  and window sections; the factor was the physical address range — now F119).
- The "exempt master / `[0x10015860]` toggling" pipeline explanation — WITHDRAWN (the
  owner's correction: boot-ordering; the loader programs CodeSentry after the APP copy).
- The rank-2-as-review-structure reading — REFUTED (the BT menu's descriptor).
- The FS-open-entry review observation (T-374's sub-case 1) — IMPOSSIBLE-LEANING.
- The "the manual discriminator is a new experiment" framing — corrected (performed
  2026-12-07; recorded on XHF-572 and F118; it set the fix shape).
- The T-364/T-365 static region ends — refined ±1 by the live registers (F119's corrections;
  the live values are authoritative).

## 6. The orientation path for a fresh lead

1. `AGENTS.md` (the operating rules — including the new go-pinning rule).
2. The Linear document **"Research state — X half (live orientation)"** (the navigation
   page; its 2026-12-11 header update points here).
3. **This checkpoint** (the state of knowledge).
4. `research/runbooks/h12-live-session-log.md` (S69–S80: the week's live arc, including
   the dated corrections).
5. The pending-decision record: **XHF-609's disposition comment** (§3 above).
6. `docs/linear-mcp-workflow.md` (the board conventions); the frozen ledgers and Notion
   are history only.

*Lead's checkpoint, 2026-12-11. GitHub holds the evidence; Linear holds the status; the
owner holds the one pending decision.*
