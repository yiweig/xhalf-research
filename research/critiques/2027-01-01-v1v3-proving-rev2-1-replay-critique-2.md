# Plan-critic review — Round 2 — V1+V3 proving-session plan **Rev 2.1 session-replay amendment** @ `e22a102`

**Reviewed plan:** `research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md` at commit **`e22a102d310fdd127e8aff51efa8c3530266c70a`**; file SHA-256 **`acf77b0eae42c16949025f61885ce193d90c8fd1769a4b57dbb302b7503287aa`** (verified: `git show e22a102:… | shasum -a 256` == worktree file; `git status --porcelain` empty; `diff` commit vs worktree identical).
**Parent plan:** `research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md` @ `2d013723339b780bf0bfc5ad8f5b7cc71df66ca7`, blob SHA-256 `fb700b14bc33c02b67916e7dc455f02b24161fe61c8ba217398b74a774e33172` (verified).
**Round 1 critique (reviewed):** `research/critiques/2027-01-01-v1v3-proving-rev2-1-replay-critique.md` @ `e22a102`, blob SHA-256 `37025f764d604c3c64a7aa369cda9744ea495f8d0e9db1c562842f605dda6dc4` (verified).
**New files under review:** `scripts/images/t498_card_prep.py` SHA-256 `5c4b4b3e79fb06980e508a3aafaa3a548163b3d2b5acb4f2bcd8ace1d3726a08`; `tests/t498_card_prep_test.py` SHA-256 `4232153e0e5c697d8c473a2788286637bdf60f3176efe531ea434ed61a604e57`; `tests/t498_rev21_plan_gate_test.py` SHA-256 `83b29757ee5a14e7df21872dd6ce26a63f623ea5a9358405591bb486c3efdc14` (all verified on disk).
**Record read independently:** the Rev 2.1 file end-to-end, the parent plan diff (`2d01372` → `e22a102`), `research/sessions/2027-01-01-t498-sitting-closeout.md` and `research/sessions/2027-01-01-t498-closeout-addendum.md`, the five T-498 logs (key pass/audit lines; diff `3215d79..e22a102 -- research/sessions/logs/` empty), `scripts/images/t498_card_prep.py`, both new test files, `scripts/patches/t482_session_preflight.py` (`check_card`), `docs/macos-usb-exclusivity-checklist.md` @ `a9c5148`, `AGENTS.md` (go-pinning l.30–32, `.brn` rule l.28, owner card-copy rule l.41, stop conditions, tiers).
**Scope:** adversarial review only; read-only everywhere except this file; no camera/USB, no `/Volumes`, no `diskutil` on real volumes, no Linear access (per task permissions), no git commit/push.

VERDICT: CHANGES REQUIRED

**One-line summary:** Round 1's E1–E6 and N1–N7 are substantively applied and every pin, script block and test result the plan claims is verified true; however the Round 2 edits introduced three textual regressions that must be fixed before the owner sees a Tier-3 go — the fresh-go requirements (§14.5 item 2) literally contain an unexpanded template expression `" + CARD_SCRIPT_SHA + "` instead of the pinned script SHA, the A2 row's new entry state says "USB connected … (cable stays in)" while its own action and the §3.3 pre-A2 gate are "cable still out", and the A2 pre-plug auto power-off "restart cold A0 only" path conflicts with A0's "(after S0.6)" entry state, the S0 "mandatory HOLD gate before touching Firmware Update menu", and the §6 S0 budget/partition — plus two stale contradictions left behind (mandatory S0.0 vs §11 C4's "zero-touch default"/"optional" host sweep, and the dropped outside-sitting provenance note over §3.2's "Format Card A in camera") and one self-contradictory pre-declared recovery action (`R-IDLE-PREOFF`: "no menu entry" vs "solely to read version display `2.00`"). All six are small plan-text edits with no pin/script change.

**Findings: 13 — 6 must-fix (E) and 7 non-blocking (N).** (Round 2 numbering; distinct from Round 1's IDs.)

---

## Findings (ordered by severity)

### R2-E1 — §14 contains literal unexpanded template placeholders instead of the pinned card-script / test SHAs (breaks the §14.5 go requirement)

**Severity: E — must fix before the owner sees the plan.**

**Exact quotes (lines 712, 728, 733):**
- line 712 (§14.2 N2 row): `added pinned tested script scripts/images/t498_card_prep.py (SHA `" + CARD_SCRIPT_SHA + "`, tests/t498_card_prep_test.py SHA `" + CARD_TEST_SHA + "`, **20 PASS, 0 FAIL** …)`
- line 728 (§14.4): `go explicitly pins script SHA `" + CARD_SCRIPT_SHA + "` as well.`
- line 733 (§14.5 item 2): `plus host card script scripts/images/t498_card_prep.py SHA `" + CARD_SCRIPT_SHA + "`.`

**Evidence / why it matters:** These are Python-style concatenation expressions, not hashes. The plan does pin the real values in §3.2 (line 163: script `5c4b4b3e79fb06980e508a3aafaa3a548163b3d2b5acb4f2bcd8ace1d3726a08`, test `4232153e0e5c697d8c473a2788286637bdf60f3176efe531ea434ed61a604e57`) and the §3.3 log-header bullet (line 178) points to "§3.2/§14" — §14's copy is the broken one. §14.5 is the contract for what the owner's go message "must all appear verbatim"; a go that copies item 2 verbatim names an unrenderable placeholder instead of the script hash, violating the go-pinning rule (AGENTS.md l.30: a go names the hashes it covers). The direct `t495` gate wrapper (`tests/t498_rev21_plan_gate_test.py`) checks only the three `sh` blocks and §2.1–§2.3, so this slipped through the lead's own "verified programmatically on final file" claim (§14.1).

**Concrete fix:** replace all three occurrences with the real hashes:
- `CARD_SCRIPT_SHA` → `5c4b4b3e79fb06980e508a3aafaa3a548163b3d2b5acb4f2bcd8ace1d3726a08`
- `CARD_TEST_SHA` → `4232153e0e5c697d8c473a2788286637bdf60f3176efe531ea434ed61a604e57`

In §14.5 item 2 also say "and host card script `scripts/images/t498_card_prep.py` SHA-256 `<full 64-hex>`" (not just for the six). Add a freeze-time check to §14.1 such as: `grep -n 'CARD_SCRIPT_SHA\|CARD_TEST_SHA\|" + ' <plan>` must return nothing; and have `t498_rev21_plan_gate_test.py` assert no unexpanded `CARD_*_SHA` token remains in the plan.

---

### R2-E2 — A2 row entry state contradicts its own action and the §3.3 pre-A2 gate ("USB connected … cable stays in" vs "plugs USB cable … with THIS screen showing" / "cable still out"); the named refusal screen was dropped

**Severity: E — must fix before the owner sees the plan.**

**Exact quote (line 319, entry-state column):**
> `| A2 | USB connected, refusal/USB screen showing (cable stays in) | **PRESS NOTHING — keys are inert here.** First lead runs **pre-A2 `pgrep` gate** … and tells owner plug-OK; then owner **plugs USB cable into Mac with THIS screen showing** (expect <10 s cable-out check; if camera auto-powers off while cable out, do NOT plug …) |`

**Evidence:** The same row's action has the owner plug the cable in; §3.3 line 279 (ii) says "**immediately before plugging USB at A2** (camera at priming refusal screen, **cable still out**)". The parent plan's A2 entry state was `**Priming refusal screen: "FIRMWARE FILE IS CORRUPTED / TURN OFF THE CAMERA"** (expected on stock key — candidate's owner-key V fails stock RSA verify)`. The Rev 2.1 edit replaced it with A3's entry state ("USB connected, … cable stays in" — A3's row line 320 is exactly this), and the expected screen name that "THIS screen" referred to is no longer named in the row.

**Why it matters:** A2 is the "button card" row at the moment the USB cable goes in. An entry state that says the cable is already connected and stays in can cause the operator/owner to skip the pre-plug 4-daemon `pgrep` gate (`Image Capture`/`Photos`/`Preview`/`ptpcamerad`, §3.3 line 279) or to believe the refusal screen need not be confirmed before plugging; it also removes the pre-plug screen-confirmation check (the refusal screen is the expected stock-RSA refusal `R-PRIME`; a different screen must abort per the abort column).

**Concrete fix (replace the A2 entry-state cell):**
> `| A2 | **Priming refusal screen `"FIRMWARE FILE IS CORRUPTED / TURN OFF THE CAMERA"`** showing (expected on stock key — candidate's owner-key `V` fails stock RSA verify), **USB cable still OUT / unplugged** | **PRESS NOTHING — keys are inert here.** First lead runs **pre-A2 `pgrep` gate** … and tells owner plug-OK; then owner **plugs USB cable into Mac with THIS screen showing** … |`

(Optionally reword "expect <10 s cable-out check" to "do the pre-A2 check and plug promptly while this screen is up (drawer screens can idle auto power-off)" so it is not misread as a new speed rule.)

---

### R2-E3 — A2 pre-plug auto power-off "restart cold A0 only" conflicts with A0's "(after S0.6)" entry state, the S0 "mandatory HOLD gate before touching Firmware Update menu", and the S0 budget/partition (does S0 repeat — or is the mandatory gate skipped?)

**Severity: E — must fix before the owner sees the plan.**

**Exact quotes:**
- A2 row line 319: `if camera auto-powers off while cable out, do NOT plug — camera is stock RAM pre-wrapper, tell lead and restart cold A0 only`
- §3.3 line 279 (ii): `If camera auto-powers-off while idle cable-out at A2 refusal, RAM is still stock (wrapper has not run): do not proceed from that boot — restart from a fresh A0 cold power-on only.`
- A0 row line 317: `| A0 | Fresh power-on from OFF (after S0.6), **on battery, USB unplugged**, Card A seated, nothing armed in RAM |`
- §4 Phase S0 heading line 301: `### Phase S0 — Pre-A0 read-only USB open/session/.brn-guard/close smoke test (mandatory HOLD gate before touching Firmware Update menu)`
- §6 line 369: the S0 exit partition is described as `exhaustive` and the budget as `at most 2 total invocations … (initial run + at most ONE retry total via either R-SMOKE-PRELINK OR the non-Errno 13 R-SMOKE-LINK branch — never both …)`.

**Evidence / reasoning:** A fresh A0 boot after the A2 auto power-off is **not** "after S0.6". Two readings are open and the plan does not choose:
1. **Skip S0** (likely the lead's intent). Then the operator touches `MENU → Firmware Update` on a boot that never ran the "mandatory HOLD gate before touching Firmware Update menu", with no sentence saying the S0 gate is per-go rather than per-boot; and the S0 budget is untouched (1 of 2 runs used).
2. **Re-run S0 (S0.1→S0.4)** to honour the gate. That consumes the second and last smoke invocation of the go, but §6's partition only allocates the second run to `R-SMOKE-PRELINK` or the non-`Errno 13` `R-SMOKE-LINK` retry — neither occurred (run 1 passed) — so this path is not authorized by the budget text.

Either reading is an operational error: (1) skips a gate declared mandatory; (2) runs a smoke invocation the partition says is unallocated. The A0 row must admit the restart and the S0 rule must state explicitly what happens on it; the wrapper has not run (A3 never started), so the "at most once per boot / per go" wrapper rules are unaffected.

**Concrete fix (recommended: reading 1, explicit):** add one sentence to A2 row and §3.3 (ii):
> `This restart is a direct cold A0 boot from OFF and does NOT re-run S0 (the go's single S0 smoke already passed; its 2-run budget is not consumed by this restart, and no new smoke run is authorized). The pre-A2 4-daemon pgrep gate is the host check for this boot; A1 priming must again reach the expected refusal screen (R-PRIME) before A2.`

and change A0's entry state to:
> `Fresh power-on from OFF (after S0.6; or after the A2 pre-plug auto power-off restart, in which case S0 is NOT repeated — see A2/§3.3)`

(If the lead instead wants S0 repeated, §6 line 369 must add an explicit partition clause for a post-PASS A2-restart re-run as run #2 and R-SMOKE-*/budget text updated accordingly — but that is more invasive and not needed.)

---

### R2-E4 — `R-IDLE-PREOFF` allowed power-on says "no menu entry" yet requires reading the version display `2.00`, which the plan itself only locates behind the menu (`MENU → Firmware Update` `eStage=1` update screen / `MENU`)

**Severity: E — must fix before the owner sees the plan.**

**Exact quote (line 381, R-IDLE-PREOFF required action):**
> `owner may perform **at most one** normal power-on on battery (USB unplugged, card untouched, no menu entry) solely to read version display `2.00` and confirm normal stock shooting UI, then **power OFF cleanly via power switch** and report.`

**Evidence:** The plan's own version-display locations are menu screens:
- §3.1 line 140: `A0's eStage=1 update screen re-verifies version display 2.00 before any A1 press` — `eStage=1` is reached via `MENU → Firmware Update` (A0 row line 317).
- C0 row line 346: `Check version display (MENU / firmware version display)`.
- No non-menu version display is named anywhere in the plan.

Round 1's E3 replacement text did not contain "no menu entry"; the lead added it in the Round 2 rewrite.

**Why it matters:** This is the pre-declared recovery action after an unexpected A6/A7-phase auto power-off. A literal reader cannot both obey "no menu entry" and read `2.00`; an owner trying to read the version would enter `MENU → Firmware Update` (the one menu the row is trying to keep closed) or skip the readback. It also contradicts the row's own purpose ("solely to read version display `2.00`").

**Concrete fix:** replace `(USB unplugged, card untouched, no menu entry)` with:
> `(USB unplugged, card untouched, no `Firmware Update` OK press and no `eStage=1`/`eStage=2` press — navigation only to read the version display; if the version display is only reachable on the `eStage=1` update screen, enter it with a card in the camera and press nothing, or skip the version readback and report the normal shooting UI)`

and keep "no update-menu re-entry for install" as the operative prohibition.

---

### R2-E5 — §11 C4 still describes the superseded "zero-touch default" + "optional current host sweep"; contradicts mandatory S0.0

**Severity: E — must fix before the owner sees the plan** (owner-facing mapping of T-483's conditions; exactly the premise Round 1 E5 was about).

**Exact quote (line 574, §11 C4 "How this plan addresses it"):**
> `Enforced by (zero-touch default) prior 8 PASS host full-filesystem sweep + refreshed owner attestation + S0 brn_guard + runtime per-round guards (optional current host sweep per §3.2 if card removed while OFF); …`

**Evidence:** Rev 2.1 §3.1 line 140 ("**Rev 2.1 Card A state & mandatory S0.0 pre-sitting host check (replaces old zero-touch carry-over reliance)** … **MANDATORY before S0.1** — zero reliance on stale staging or stale preflight"), §3.2 lines 167–169 (mandatory `clean-candidate`), §4 S0.0 row line 305, §1 item 10 line 40, §14.2 E5 row. The parent's N2 sentence was edited in §1.10 but §11 C4 was not updated; it still states the prior two-`8 PASS` zero-touch stack and calls the host sweep "optional", which directly contradicts the new mandatory card-removal + fresh `8 PASS` gate. Round 1's E5 disposition row even claims §11 updates that do not exist.

**Concrete fix (line 574 enforcement clause):**
> `Enforced by mandatory S0.0 pre-S0.1 camera-OFF host clean-candidate (pinned t498_card_prep.py removes FW_TEMP.DAT/._* and re-runs --expect candidate 8 PASS) + refreshed owner attestation + S0.1 normal-shooting-boot card check + S0 brn_guard + runtime per-round guards; the Phase B one-card stock reload is likewise host-verified (reload-stock, --expect stock 8 PASS); no optional sweeps — no .brn anywhere in plan …`

---

### R2-E6 — §3.2 "Prepare Card A" recipe lost the outside-sitting provenance note; step 1 now reads "Format Card A in camera" with nothing marking it as pre-sitting, contradicting "Never reformat Card A inside Rev 2.1"

**Severity: E — must fix before the owner sees the plan.**

**Exact quotes:**
- Current §3.2 lines 149–150: `**Prepare Card A (install card — candidate only):**` / `1. Format Card A in camera, then **shoot at least one ordinary JPEG photo** … Power camera **off**.` (steps 1–4 end line 155 `Safe-eject and reinsert Card A into the powered-off camera.`)
- §3.1 line 140: `Never reformat Card A inside Rev 2.1.` ; §3.2 S0.0 block line 169: `never format Card A mid-sitting`.
- Parent plan (`2d01372`) line 133 tail (present in the diff, removed by Rev 2.1's replacement of that line): `**Never reformat Card A in Rev 2 if it already passes.** Base preparation recipe below is retained verbatim from f4d2e13 for provenance (steps 1–4 apply only to preparing a fresh card outside the sitting — never format Card A mid-sitting):`

**Why it matters:** With S0.0 mandatory, `Prepare Card A` is historical preparation already completed at T-482/T-498; a fresh reader following §3.2 could execute step 1 ("Format Card A in camera"), erasing the verified candidate/JPEG state and directly violating the plan's own prohibition (and the fresh go does not authorize a format). The provenance sentence existed in the parent and was dropped when the whole line 133 was replaced — a half-applied edit.

**Concrete fix:** restore a provenance line immediately under the §3.2 heading (before "Prepare Card A"):
> `**Sitting-time vs outside-sitting provenance:** the "Prepare Card A" steps 1–4 (and the "Prepare Card B" block) are retained verbatim from f4d2e13 for preparing a fresh card **outside the sitting**; Card A is already prepared and verified from T-482/T-498. Inside Rev 2.1 the only sitting-time card actions are **S0.0 `clean-candidate`** (mandatory, before S0.1) and the Phase B **`reload-stock`**; **never format Card A mid-sitting** (no format is authorized by this go).`

(Also mark the Card B block inapplicable for this record — see R2-N5.)

---

### R2-N1 — §5 statute still says "Quit Image Capture and Photos" only — Preview omitted from the non-negotiable list

**Severity: N — should fix in the same revision (half-applied E6-adjacent text).**

**Quote (line 357):** `**Quit Image Capture and Photos, keep icdd + ptpcamerad under the guard's full-lifetime suppressor:** quit Image Capture and Photos before any USB attach (verify pgrep empty); NEVER waive icdd again …`

**Evidence:** §3.1 item 1, §3.3 (i)(ii)(iii), §3.3 header, §14.5 item 4 and the standing `docs/macos-usb-exclusivity-checklist.md` @ `a9c5148` all require **Image Capture, Photos and Preview** quit via owner `Cmd+Q` (Preview never force-killed). §5 is the surviving pre-X131 text.

**Fix:** `**Quit Image Capture, Photos and Preview (Preview via owner Cmd+Q only — never force-kill), keep icdd + ptpcamerad under the guard's full-lifetime suppressor:** quit all three before any USB attach (verify pgrep empty for all three plus ptpcamerad); NEVER waive icdd again …`

---

### R2-N2 — Pre-A1 `pgrep` gate is not cross-referenced in the A1 row (or A0); the button card would press A1 OK without showing the gate

**Severity: N — should fix.**

**Evidence:** §3.3 line 279 (i) adds `pre-A1 while owner is stopped at eStage=1 (cable still out): run pgrep … all must print nothing before lead authorizes A1 OK`. The A1 row (line 318) still reads only `**Press OK once**`; the A2 row now explicitly names its gate ("First lead runs pre-A2 `pgrep` gate …"), A1 does not. Not safety-critical because §3.3 is fail-closed and the pre-A2/pre-A3 gates still run, but the A1 row is the button card the owner follows.

**Fix:** A1 action column: `**Press OK once — only after the lead's pre-A1 4-daemon pgrep gate PASS (§3.3 (i)); wait at eStage=1 until the lead says go.**`

---

### R2-N3 — No pre-run SHA verification step for `scripts/images/t498_card_prep.py` (the only new script that deletes/copies on the card; `t482_session_preflight.py` does not cover it)

**Severity: N — should fix (go-pinning practice).**

**Evidence:** §3.2 line 163 pins the script SHA `5c4b4b3e…`; §3.3 line 178 requires the SHA in the log header; §14.5 item 2 (once R2-E1 is fixed) requires the go to name it. But §3.1 item 2 ("Confirm unmodified pinned sources and new host scripts") lists only the `t482_session_preflight.py` run, `git diff`, and `shasum` for guard/smoke; `t482_session_preflight.py` has no reference to `t498_card_prep.py` (grep: no `t498` in `PINS`). Nothing instructs verifying the script's SHA before S0.0/B0 runs it, and the script does not self-check its own hash.

**Fix:** append to §3.1 item 2: `shasum -a 256 scripts/images/t498_card_prep.py` must print `5c4b4b3e79fb06980e508a3aafaa3a548163b3d2b5acb4f2bcd8ace1d3726a08`, and `git status --porcelain -- scripts/images/t498_card_prep.py` must print nothing; record both in the host-prep log; refuse S0.0/B0 otherwise.

---

### R2-N4 — S0.0 abort parenthetical "(do NOT insert card until cleanly ejected)" can be read as "eject, then insert" after a failed run

**Severity: N — should fix (wording).**

**Quote (line 305, S0.0 abort column):** `Any REFUSE, FAIL, rc != 0, eject failure or unmounted check failure → **STOP before S0.1** (camera stays OFF; do NOT insert card until cleanly ejected); never format Card A mid-sitting`

**Why:** If the script fails at rc=2/3/4 it never ejected; a reader could run `diskutil eject` and then insert, contradicting "STOP before S0.1". §3.2 line 169 says only "STOP before S0.1". B0's abort is explicit ("never reinsert unverified card").

**Fix:** replace the parenthetical with: `(camera stays OFF; after a failed run do NOT insert the card into the camera at all — eject safely on the host only to remove it, and re-run clean-candidate to a fresh PASS or stop and report)`.

---

### R2-N5 — The record says only ONE physical SD card exists; Phase B rows and §3.2 still name "Card B" with no note that Card B does not exist in this record

**Severity: N — should fix (clarity; the controlling identity is the SHA).**

**Evidence:** owner record (only Card A exists); §14.5 item 5 (`only Card A`); §3.2 line 157 `Prepare Card B (revert card — genuine stock only, separate physical card strongly preferred)`; B1 line 336 `with Card B (FPUPDATE.DAT SHA 3c1c6629…) inside`, B2, B3, C1; §9.2/§9.3 line 458 `Card B stock … seated`. B0 line 335 correctly reloads Card A and B4 says `Card A now stock 3c1c6629…`. Because "the only discriminator … is the host-verified SHA-256 of the card's `FPUPDATE.DAT`" (§1.4), there is no safety risk; this is naming drift.

**Fix:** under the §3.2 Card B heading add: `(record: the owner has only Card A — Card B does not exist; the operative path is the one-card contingency below, and code/plan references to "Card B" in Phase B/§9 mean "the single card carrying stock FPUPDATE.DAT 3c1c6629…", i.e. Card A after reload-stock).` Optionally bold the same in the Phase B heading line 327.

---

### R2-N6 — Start-of-sitting transition if the camera is ON at the desk (T-498 final power-OFF still pending): §3.1 gives the "camera is OFF" branch but not the "camera is ON" branch, while S0.0 requires camera OFF

**Severity: N — should fix (small gap in an owner-facing step).**

**Evidence:** §3.1 line 140: `At the fresh sitting start the owner must state whether the camera is currently OFF from its last T-498 boot and whether 2.00 was read on screen: if camera is OFF, S0.1 boots it once cold …`. If the owner's last T-498 action was a check boot and the final clean power-OFF was pending (T-498 closeout l.26; addendum item 2), the camera may be ON. S0.0 (row 305 / block 167) requires `Camera OFF` before the card is removed; card-door pull while ON can cut power (owner rule).

**Fix:** add to §3.1 line 140: `if the camera is ON at sitting start: if the screen is the normal shooting UI and the version display can be read there without entering a menu, record it (or record "not read"); then power the camera OFF cleanly via the power switch and wait ~10 s before S0.0 — never remove the card while ON.`

---

### R2-N7 — `R-B4-PREOFF` §9.0 wording: "after one power cycle" could be read as requiring one more cycle than the row forbids

**Severity: N — wording/clarity.**

**Quote (line 382):** `If the one permitted candidate check power-on fails to reach normal candidate UI: do NOT cycle power again — apply **§9.0 post-install boot-failure classification FIRST** (this is a post-install candidate boot failure after one observed failed boot, per §9.0/R-BOOT-UNCLASSIFIED rules …)`. §9.0 line 430 defines the trigger as `any post-install boot … that fails to reach the Fujifilm shooting/playback UI on the rear LCD after one power cycle`.

**Why:** the row's intent is correct (the single permitted check power-on from OFF is itself the one power cycle; do not cycle again). A literal reader of §9.0's "after one power cycle" might think one more cycle is required before §9.0 applies, which the row forbids.

**Fix:** in R-B4-PREOFF insert `(the single permitted check power-on from OFF counts as the one power cycle; do not cycle again — §9.0/R-BOOT-UNCLASSIFIED apply directly)`.

---

## Checklist results (all 10 items)

1. **Premises against the record — FINDING.** Frozen target verified exactly (commit, file SHA, parent SHA, R1 blob SHA, script/test SHAs, 5 T-498 logs unchanged between `3215d79` and `e22a102`). Every §2.1–§2.3 pin re-hashed on disk matches; `flash_gate.py` re-run today gives exit 0 `VERDICT: PASS` on both candidate and stock; the new gate test and card-script test pass (31/31, 20/20). T-498 facts in the plan match the closeout/addendum/logs (S0 1 run PASS with `CloseSession -> 0x200a`; A3 `real_run rc=0 in 11.0s`/`WRAPPER_RC=0 in 12.0s`/`6 swap rounds`; pre-flash auto power-off; `2.00`/final-OFF pending). **Findings:** R2-E1 (placeholder SHAs contradict §3.2 and the go rule), R2-E5 (§11 C4 states the superseded zero-touch/optional-sweep premise), R2-E6 (parent provenance note lost), R2-N1 (§5 omits Preview). No cited CONFIRMED was found to be actually PROVISIONAL in the operative text; R-IDLE-PREOFF correctly labels the T-498 "NAND not written" claim as an inference from T-431 + owner report.
2. **The state the experiment runs in — FINDING.** Operative state definitions are coherent: S0/A3 screens, `pgrep` gates, before-A7 vs after-A7 boundary, `R-IDLE-PREOFF` (Phase A only, before A7 OK) vs `R-B4-PREOFF` (Phase B, before B4 OK), and `R-B4-PREOFF`'s §9.0 trigger match §9.0's post-install class (with the R2-N7 wording note). **Findings:** R2-E2 (A2 entry state says USB connected while the action/pre-A2 gate are cable-out), R2-E3 (A2 restart state is not defined against A0/S0) and R2-E4 (R-IDLE-PREOFF forbids menu entry while requiring a menu-only version readback). The engine-firing trigger (A7 OK and B4 OK, both at `eStage=3` `PowerMsgDrawer`) can fire only on the expected drawer; wrong-screen branches now exist and match the Round 1 E2 prescription.
3. **Conclusions vs evidence — PASS with notes.** A6/A7 wrong-screen/CANCEL rules no longer claim more than the round can distinguish; the "CANCEL is write-free only at expected eStage=2/3" boundary is stated; `R-IDLE-PREOFF` zero-power-on-when-unsure, pre-install ≠ §9.0, and `R-B4-PREOFF` candidate-still-installed are pre-declared with their alternatives. R2-E4 is an internal inconsistency rather than an overclaim; R2-N7 is a wording note.
4. **Controls and observation windows — PASS.** The 10–15 s A7 target replaces `<5 s` and is comfortably inside the owner-observed ~1 min idle window (one event, T-498); "never leave drawers idle" is procedural and labelled as not firmware-enforced (§1.11(b)). S0 4-clause gate, A3 pass criteria, `R-SMOKE-*` rows unchanged and byte-identical; S0 max-2 budget and wrapper per-boot/per-go rules unchanged. `R-B4-PREOFF`'s single check power-on is a convenience check, not a control; the control for "revert didn't run" is the `0x404990E0 bl 0x40485D00` commit boundary (cited).
5. **Misreadable outcomes — FINDING.** R2-E1 (go requirement unrenderable), R2-E2 (pre-plug gate / screen name), R2-E3 (S0 skipped-or-budget-exceeded ambiguity), R2-E4 (menu-entry contradiction), R2-N4 (insert-after-failed-run wording). Script rc semantics verified from code: rc=2 preconditions (incl. `--camera-off-confirmed`, symlink/non-mount/`--vol`, camera `04cb:030a` on IOUSB), rc=3 card-content refusal **before any deletion** (all targets pre-validated, stock source hashed before card candidate unlink), rc=4 post-copy/post-preflight failure, rc=5 eject/mount failure, rc=0 only after `8 PASS, 0 FAIL` + sidecars absent before/after preflight + `EJECT OK`. In `reload-stock`, rc=4 happens after the card's candidate `FPUPDATE.DAT` was replaced by stock — B0's abort ("STOP in Phase B with camera OFF and card on host; never reinsert unverified card") covers this safely; to be made explicit for `clean-candidate` (R2-N4).
6. **Harness and emulator assumptions — PASS with notes.** `t498_rev21_plan_gate_test.py` genuinely exercises Rev 2.1 (`m.PLAN_REL` is read as a global inside `t495_s0_gate_test.main()`, line 167), asserts the 3 `sh` block SHAs and byte-equality of §2.1–§2.3 against `2d01372`; ran 31 PASS, 0 FAIL rc 0. `t498_card_prep_test.py` ran 20 PASS, 0 FAIL rc 0; uses real `--expect` preflight (temp fixtures) and real `os.path.ismount` (negative case); USB presence is injection-only (`usb_camera_present_fn`), so the real `ioreg` string parse (`"idVendor" = 1227` / `"idProduct" = 778`) is not covered by tests — noted for day-of; `--camera-off-confirmed` remains the human gate. Tests touch temp dirs only via hardlinks; I verified pin SHAs and `git status` unchanged after running both. No Failure X114-style value injection introduced.
7. **Hidden callers and runtime dispatch — N/A / PASS.** No new code-path/caller claims in the delta. §14.3 records the index blind spot (`locate.py callers 0x40485D00` missed `0x404990E0`; raw word `0xEBFFB306` directly read). No new payload/hook/cave.
8. **Tier and rules — FINDING.** Tier 3 flash + Tier-3 `t498_card_prep` card copy; fresh go + attestation + critic gate required on the exact final commit; go-pinning enforced in §14.5 (commit + plan file SHA, 6 pins in full 64-hex, real date, `NEITHER`, H13 exclusion, engine-firing OKs, single-card contingency, (a)/(b) host-copy authorization) — **but** §14.5 item 2's script SHA is a broken placeholder (R2-E1). `AGENTS.md` l.41 card-copy rule addressed by explicit (a)/(b) owner authorization; `.brn`/`firmware*` ban, no vendor ops `0x1021–0x1026`, no `0x1027 [0,0x400)`, no writes to protected regions, CodeSentry fence unchanged; no `SIGSTOP icdd`/`kickstart` revived (phrases appear only in negations); `SESSION_APPROVED=False`, `GO_REQUIRED` unchanged; nothing left armed. `t498_card_prep.py` code check: flags `--mode {clean-candidate,reload-stock}`, `--vol`, `--camera-off-confirmed` (store_true, rc=2 if absent), `--eject` (store_true) match the plan's commands; it never runs `rm`, never writes outside the mounted `/Volumes/<CARD>` root, never touches the camera; the stock source is `firmware/original/2.00/FPUPDATE.DAT` opened read-only. §3.1 lacks a pre-run SHA check of this script (R2-N3).
9. **Failure modes and recovery — FINDING.** `R-IDLE-PREOFF` / `R-B4-PREOFF` / `R-BOOT-UNCLASSIFIED` / `R-MID` are pre-declared and reciprocal: pre-install failure ≠ §9.0; post-install candidate boot failure after the single check power-on = §9.0/R-BOOT-UNCLASSIFIED; mid-update = `R-MID` 15 min no-progress, never power off because slow; H13 `.brn` never staged; no recovery via H13 for NEITHER stated. Power cycle / battery pull / reflash-from-menu recover the RAM-level states; NEITHER has no rescue and the owner must accept it (top risk flag). Residual issues: R2-E3 (restart path), R2-E4 (self-contradictory permitted action), R2-N4 (failed-run insert wording). `t498_card_prep.py` failure modes are fail-closed with `STOP`/no-insert rules in S0.0 and B0.
10. **Cost — PASS with note.** The new host gate adds one camera-OFF card extraction/reinsert before S0.1 (~minutes) plus the Phase B reload that was already planned; the script is host-only, deterministic and offline-tested (20 checks including two mutants and real preflight). Justified by E5's actual card state (`FW_TEMP.DAT` on the only card, prior `8 PASS` predating it). No cheaper path gives the same guarantee because the owner has one card and the preflight ignores `FW_TEMP.DAT`/`._*`.

---

## Round 1 items — verified closed (independently checked against the text, not the §14.2 self-report)

| R1 item | Status in `e22a102` | Where confirmed in the plan text |
|---|---|---|
| **E1** stale Status/Lineage | **CLOSED (text)** — Status is Rev 2.1 post-T-498, closes `de7452b`/`ffc70c8`/T-498's go on `2d01372`, requires fresh critic `CONVERTED READY` on the exact final Rev 2.1 commit; Lineage lists touched sections and records commit SHA externally. | lines 3–4 |
| **E2** `<5 s` / double-press / wrong-screen | **CLOSED** — no `<5 s` speed rule; A7 target 10–15 s, "on sight" verify; "no double-press, never blind back-to-back"; A6 abort CANCEL only on expected `VerMsgDrawer`, unknown screen → no OK/no CANCEL, power off + STOP; A7 abort has wrong-screen rule (no OK/no CANCEL on unknown). | lines 323–324 |
| **E3** `R-IDLE-PREOFF` gate / §9.0 / `R-B4-PREOFF` | **CLOSED except residual R2-E4** — row restricted to Phase A pre-A7; certainty gate; zero power-ons when unsure; pre-install failure ≠ §9.0; T-431/T-430 citations; `R-B4-PREOFF` added with candidate-stays-installed and §9.0 for post-install check-boot failure; A6/A7/B4 reference both rows. Residual: "no menu entry" vs reading `2.00` (new in R2). | lines 323, 324, 339, 381–382 |
| **E4** T-498 `2.00`/final-OFF overclaim; NAND inference label | **CLOSED** — pending status stated honestly in Status/§3.1/§1.11(e); NAND-not-written labelled an inference from T-431 (`0x404990E0 bl 0x40485D00`) + owner report; RAM-clear labelled T-430 §3.4 model claim; addendum committed. | lines 3, 47, 140, 381, 708–709 |
| **E5** "zero card-file modification" / `FW_TEMP.DAT` | **CLOSED except residual R2-E5 and R2-E6** — `FW_TEMP.DAT` staging on SD root documented; S0.0 mandatory `clean-candidate` before S0.1; §1.10 updated; §3.1/S0.0 row/S0.1 row/§3.2 block updated; addendum; `t498_card_prep.py` + tests pinned. Residuals: §11 C4 still zero-touch/optional, and the outside-sitting provenance note was dropped. | lines 40, 140, 163, 167–169, 305–306 |
| **E6** attestation template Preview + plan file SHA | **CLOSED** — §3.3 header names all three apps `Cmd+Q` (Preview never force-killed), `pgrep -x` all three + `ptpcamerad` pre-S0.3 and re-checked pre-A2/A3, plan file SHA-256 alongside commit, Rev 2.1 critic verdict, `31 PASS` on the Rev 2.1 file, S0.0 output, (a)/(b) authorization. | line 178 |
| **N1** §1.9 n=1 / "never tested under guard" / 15÷15 | **CLOSED** — n=2 S0 opens (X130 Preview-running, T-498 Preview-quit), T-498 Preview-quit n=1, A3 tested once under guard; 15/15 attributed to the 2026-12-31 owner analysis (`XHF-752`/T-497). | lines 38, 131 |
| **N2** one-card actor / unpinned script / `8 PASS` gap | **CLOSED as to substance; SHA text broken by R2-E1** — script pinned in §3.2, 20-PASS tests, all checks verified in code (validate-all-before-delete, stock hash before unlink, `copyfile`+fsync, preflight SHA, sidecar post-checks, eject+ismount), owner-only physical handling, (a)/(b) authorization. | lines 163, 167–169, 712, 728, 733 |
| **N3** pre-A3 `pgrep` after attach | **CLOSED as to text** — pre-A1 + pre-A2 (cable out) + pre-A3 gates added; pre-A2 gate fail-closed; pre-A3 records 3 GUI + `ptpcamerad` status. (See R2-E2/R2-N2 for consistency.) | lines 279, 319 |
| **N4** §1 unmodeled Rev 2.1 additions | **CLOSED** — §1 item 11 (a)–(e) before §2. | lines 42–47 |
| **N5** `t495` test hardcodes parent `PLAN_REL` | **CLOSED and re-run** — new wrapper test runs 31 tests on Rev 2.1 path; I ran it: `SUMMARY: 31 PASS, 0 FAIL`, rc 0; block SHAs and §2.1–§2.3 identity asserted. | line 699; `tests/t498_rev21_plan_gate_test.py` |
| **N6** idle-timer precision | **CLOSED** — "one observed event, ~1 min, exact timer/eStage=2 unmeasured" everywhere; "`eStage=2` idle timeout — observed live" removed. | lines 44, 381 |
| **N7** T-431/T-430 citations | **CLOSED** — `R-IDLE-PREOFF` and `R-B4-PREOFF` cite `0x404990E0 bl 0x40485D00` and T-430 §3.4. | lines 381–382 |

No unresolved Round 1 must-fix item was found; the six Round 2 E items are (i) regressions or stale text created/left by the R1 fixes (E1–E6 above) and (ii) are all one-line/one-sentence text edits with no pin, script or camera-facing change.

---

## Mechanical / offline verification performed (2027-01-01, read-only)

- `git status --porcelain` empty; `HEAD` == `e22a102d310fdd127e8aff51efa8c3530266c70a`; plan worktree file == `git show e22a102:…`; SHA-256 `acf77b0e…3287aa`.
- `shasum -a 256`: candidate `579872bb…a9a4`, stock `3c1c6629…5d68`, guard `1376573b…f0811`, smoke `a4ff8fc0…57ff3`, wrapper `93afa3ba…cc85`, driver `b8075dd1…251f8`, flash_gate `57d24270…53b0`, preflight `691eeeac…ec3d`, `tests/t495_s0_gate_test.py` `405c7ca8…6a17`, `t498_card_prep.py` `5c4b4b3e…6a08`, `t498_card_prep_test.py` `4232153e…4e57` — all match §2/§3.2.
- `python3 -B tests/t498_rev21_plan_gate_test.py` (Python 3.14.6, `/usr/local/bin/python3`): `SUMMARY: 31 PASS, 0 FAIL`, rc 0.
- `python3 -B tests/t498_card_prep_test.py`: `SUMMARY: 20 PASS, 0 FAIL`, rc 0. Pin SHAs unchanged before/after; `git status` clean after.
- `.venv/bin/python3 -B scripts/images/flash_gate.py` on signed candidate and on stock: exit 0, `VERDICT: PASS` both.
- `git diff --stat 3215d79 e22a102 -- research/sessions/logs/` empty (5 T-498 logs immutable); `git show --stat e22a102` touches only the plan, the R1 critique file, the addendum, and the 3 new files.

---

## What I could not check, and why

- **No Linear access this round** (task permissions: "no Linear access/writes"). I did not verify the lead's statements that Linear `T-498` / `Research state` wording was corrected, nor the current Linear statuses of T-498/T-493/T-495; I relied on the committed plan, closeout, addendum and logs.
- **No live camera / USB / card:** I did not touch the camera, USB, `/Volumes`, or run `diskutil` on any real volume. Whether Card A currently holds `FW_TEMP.DAT`/`._*`, whether the camera is currently OFF, and whether `2.00` was read after T-498 remain unverified by me — these are owner-attested gates at the fresh sitting start (§3.1/S0.0/S0.1/A0). The `ioreg` `idVendor=1227`/`idProduct=778` parse in `t498_card_prep.py` is code-inspected only (offline tests inject the USB predicate); worth a glance on the host when the camera is unplugged, with `--camera-off-confirmed` as the human gate.
- **T-498 logs read by key lines only** (pass lines, operator audit lines, console/guard tails); I did not read all 17k+17k+… bytes of every log. R1 read them in full.
- **Did not re-run** the T-483 flash-readiness suite, T-493 validation suite or `t495_s0_gate_test.py` standalone (their subjects are byte-unchanged pins already validated; I re-ran `flash_gate.py` and the two Rev 2.1 tests).
- **No measurement of the camera idle timer**; the ~1 min figure is the owner's single T-498 observation as recorded.

*End of critique. The review is of `e22a102`; the lead should fix R2-E1…E6 (R2-N1…N7 as appropriate), re-freeze a new Rev 2.1 plan commit, record the new commit + plan file SHA, re-run the two offline tests, and obtain a fresh `plan-critic CONVERTED READY` on that exact commit before asking the owner for the Tier-3 go.*
