# Plan-critic review — V1+V3 proving-session plan **Rev 2.1 session-replay amendment** @ `78dff98`

**Reviewed plan:** `research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md` at commit **`78dff983080c6b96aee05a11e507d95993ac7a35`**; file SHA-256 **`9ee23bb6553d0824d7413e1184b2e0620ae2c84bedaf491e7f5658b5b3bfbb8c`** (worktree == `git show 78dff98:…`).
**Parent plan reviewed previously:** `research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md` @ `2d013723339b780bf0bfc5ad8f5b7cc71df66ca7`, file SHA `fb700b14bc33c02b67916e7dc455f02b24161fe61c8ba217398b74a774e33172`; prior `CONVERTED READY` critique `research/critiques/2026-12-31-v1v3-proving-rev2-critique-4-t495-gate-only.md` @ `d10315cec09d6f8b569f6f5b90f424a5ab52e0e6`.
**Record read independently:** `research/sessions/2027-01-01-t498-sitting-closeout.md` @ `3215d792d3b04c8af905e8f443f40bf6ba90f948`, all five T-498 logs (`t490-s0-smoke-20270101-053400.log`, `t490-s0-console-20270101-053400.log`, `t490-v1v3-rev2-20270101-054726.log`, `t490-console-rev2-20270101-054726.log`, `t490-guard-stdout-20270101-054726.log`), `research/disassembly/T-431-confirm-cancel-census.md`, `research/disassembly/T-405-install-verifier-map.md`, `research/disassembly/T-404-corrupted-gate-map.md` (cited lines), `research/patches/T-430-swap-design-rev2.md`, `scripts/patches/t482_session_preflight.py`, `docs/macos-usb-exclusivity-checklist.md` @ `a9c5148`, `AGENTS.md`, and Linear `XHF-754`/`XHF-752`/`XHF-753`/`XHF-750`/`XHF-749`/`XHF-746`/`XHF-741` (read-only).
**Scope:** adversarial review only; read-only everywhere except this file; no camera/USB/card access, no live driver, no Linear writes. Camera may still be ON or OFF at the owner's desk; I did not touch USB or mount any card.

**VERDICT: CHANGES REQUIRED**

**One-line summary:** The Rev 2.1 delta is correctly limited to operational text and every pinned script/image and all three §3.3 `sh` blocks are byte-identical to `2d01372`; however the plan cannot go to the owner as-is: the top-of-plan Status is still the stale Rev 2/T-495 status, the new `<5 s` A6→A7 rule pressures the owner into pressing OK without a wrong-screen branch, `R-IDLE-PREOFF` allows a power-on on an insufficient ("powered off cleanly") certainty test and misapplies §9.0 to a pre-install boot, the record contradicts the "T-498 booted stock 2.00 confirmed" and "Card A zero card-file modification" premises, and the §3.3 owner-attestation template omits the new root-cause `Preview` quit and the plan file SHA.

**Findings: 13 — 6 must-fix (E) and 7 non-blocking (N).**

---

## Findings (ordered by severity)

### E1 — Status/Lineage header is stale: still Rev 2 T-495 / 2026-12-31; omits the T-498 go closure; says pending "gate-only" `CONVERTED READY`

**Severity: E — must fix before the owner sees the plan.**

**Plan quote (line 3, unchanged from `2d01372`; line 4 likewise unchanged):**
> **Status:** REV 2 **T-495 gate-only amendment** (post-Failure X130; prepared OFFLINE for a **future fresh sitting** — **NO camera attempts on 2026-12-31 after X130**). All prior live goes (`de7452b`, `ffc70c8`) are **CLOSED** … pending `plan-critic` gate-only `CONVERTED READY` on exact new commit SHA.

**Evidence:**
- File diff `2d01372` → `78dff98`: line 1 title changed to Rev 2.1, but **line 3 Status and line 4 Lineage are byte-identical to `2d01372`**. `git diff 2d01372 78dff98` shows no change to those lines.
- The prior `CONVERTED READY` (`d10315c`) was on **`2d01372`**, not on this file; line 3 says "pending `plan-critic` gate-only `CONVERTED READY` on exact new commit SHA", which does not tell the lead/owner that the Rev 2.1 text itself needs a fresh verdict.
- T-498 (`XHF-754`, commit `3215d79`) closed the **2027-01-01 go on `2d01372`** pre-flash; §6 line 354 and §14.1 line 682 say so, but the Status line still lists only `de7452b`/`ffc70c8` as closed and still says "NO camera attempts on 2026-12-31 after X130".
- §14 has no freezing/commit-placeholder line of its own; §13.6 line 674's "this plan file is frozen at the commit handed to plan-critic" is historical T-495 text. The owner-facing top of the plan currently reads as the T-495 amendment, not the post-T-498 Rev 2.1 replay.

**Why it matters:** The top-of-file Status is what the lead and owner read before a Tier-3 go. It can cause the lead to wait for/quote the wrong critic verdict, fail to tell the owner that T-498's go is dead, or present a Rev 2.1 plan with a Rev 2 status. The plan-critic gate is part of the Tier-3 approval; the status must name the exact final Rev 2.1 commit.

**Concrete replacement (line 3; update line 4 similarly):**
> **Status:** **REV 2.1 session-replay amendment** (post-T-498; prepared OFFLINE for a **future fresh sitting**). All prior live goes (`de7452b`, `ffc70c8`, and T-498's 2027-01-01 go on `2d01372`) are **CLOSED/dead**; T-498 ended pre-flash with the owner reporting normal startup on stock `2.00` (numeric `2.00` readback and final clean power-OFF still to be confirmed at the next sitting — see E4). The T-493 guard/smoke pins and T-495 S0 gate are unchanged; this Rev 2.1 delta is operational/procedural text only (§14). Prior critic records are §13.4/§13.5/§13.6 and `research/critiques/2026-12-31-v1v3-proving-rev2-critique-4-t495-gate-only.md`. **Pending `plan-critic` verdict on the exact final Rev 2.1 commit.** HOLD stands on all camera, SD-card, USB and flash actions until `plan-critic` returns `CONVERTED READY` on that exact final commit AND the owner issues a fresh explicit Tier-3 go naming that commit + its plan file SHA + all pins below, plus a refreshed day-of attestation at the camera.
>
> **Lineage:** Rev 2.1 edits are isolated to §3.1, §3.3, §4 A6/A7, §6 `R-IDLE-PREOFF`/budget note, and §14; all other text is inherited from `2d01372` (which in turn supersedes `f4d2e135…`). Rev 2.1 is a new plan revision and needs its own `CONVERTED READY`; the `d10315c` verdict on `2d01372` does not cover it.

---

### E2 — The `<5 s` A6→A7 rule + wrong-screen-name wording creates speed-over-verification and double-press risk; there is no "if not `PowerMsgDrawer`" branch

**Severity: E — must fix before the owner sees the plan.**

**Plan quotes (lines 310–311):**
- A6 action: "…**Rev 2.1 hard timing rule:** owner must already be standing/sitting AT the camera with battery full confirmed and must NOT step away or pause — **after reading this `PowerMsgDrawer` confirmation immediately advance to A7**…"
- A7 action: "**Rev 2.1 zero-idle rule:** verify on sight that the screen IS the expected `PowerMsgDrawer` and immediately **Press OK once without delay (target <5 s from A6 OK landing on `PowerMsgDrawer` — never leave this drawer idle)** (ENGINE-FIRING, DESIGNED ACTION #2 — fires update engine `0x40485D00`)."

**Evidence / reasoning:**
- A6's state is `eStage=2` **`VerMsgDrawer`** (line 310 state column: "Confirm `2.00 -> 2.00` (`eStage=2`, `VerMsgDrawer`)"). Calling the A6 screen "this `PowerMsgDrawer` confirmation" is the wrong screen name and can be read as "press OK on the PowerMsgDrawer immediately" or "press A6/A7 back-to-back". The T-498 Linear operational delta (`XHF-754`) independently words it as "A6 OK then A7 OK immediately back-to-back"; the plan's A6 wording mirrors that risk.
- T-431 §2.4/§3 (`CONFIRMED`): OK at `eStage=2` re-runs the version gate (`0x40499048`) and draws `PowerMsgDrawer`; **OK at `eStage=3` is the first commit-class call** (`0x404990E0 bl 0x40485D00`), i.e., the engine fires on the A7 press. A double press at A6 lands the second press on `PowerMsgDrawer` and fires the engine **before the owner verifies the drawer**.
- A7 says "verify on sight" but gives no instruction for the case where the screen is **not** the expected `PowerMsgDrawer` (e.g. `FailDrawer`, `CancelDrawer`, a menu, error/blank, or a newly drawn drawer after an unexpected A6 landing). The only abort text is the A6/A7 "press CANCEL once" for a deliberately aborted valid confirm screen. A speed target with no wrong-screen branch invites pressing OK on whatever appeared.
- The idle auto power-off was an **owner observation of one event at `PowerMsgDrawer` after ~1 min** (T-498 closeout l.26/32); the exact timer is not measured. A target of 10–15 s is comfortably inside ~1 min and leaves time to read the screen; `<5 s` is not required and prioritizes speed over verification.

**Concrete replacement text:**
- A6 action:
  > **Press OK once (DESIGNED ACTION #1 — NOT CANCEL).** **Rev 2.1 timing rule:** stay at the camera continuously from the A5 confirm screen onward; do not step away or pause on any confirm/drawer screen. First verify the screen is `VerMsgDrawer` showing `2.00 -> 2.00` and that Card A (candidate `579872bb…`) is in the camera; then press OK **once**. The camera then draws `PowerMsgDrawer`; go to A7 and verify it on sight before pressing OK there.
- A7 action:
  > **Rev 2.1 zero-idle rule:** verify on sight that the screen IS the expected `PowerMsgDrawer`; then press OK **once**, promptly and without leaving the drawer idle (**target 10–15 s from the drawer appearing; `<5 s` is not required**). **Never press OK twice in one motion; never press OK on any screen that is not exactly the expected `PowerMsgDrawer`.** If the screen after A6 OK is not the expected `PowerMsgDrawer` (e.g. `FailDrawer`, `CancelDrawer`, a menu, error/blank), **do NOT press OK and do NOT press CANCEL** on an unknown screen — power off via the power switch (or follow the screen's own power-off instruction) and STOP/report. Only the expected `eStage=2`/`eStage=3` confirm/drawer screens have the pre-declared write-free CANCEL abort; the `eStage=1` Cancel path is not write-free (T-431 §4.4).
- A6 abort column: add "if the screen is not the expected `VerMsgDrawer` `2.00 -> 2.00`, do not press OK; power off via power switch (or follow the screen's own power-off instruction) and STOP/report — do not press CANCEL on an unknown screen."
- A7 abort column: add the sentence "A7 OK on a screen other than the expected `PowerMsgDrawer` is not authorized; do not press OK (or CANCEL) on an unexpected screen — power off and STOP/report."
- §14.1 / §6 `R-IDLE-PREOFF` / go message: do **not** repeat "A6 OK then A7 OK immediately back-to-back"; use "verify each screen before its single OK, and do not leave either drawer idle."

---

### E3 — `R-IDLE-PREOFF` allows a power-on on an insufficient "powered off cleanly" test; misapplies §9.0 to a pre-install boot; Phase B `B4` pre-revert power-off has no row

**Severity: E — must fix before the owner sees the plan.**

**Plan quote (line 368):**
> …if camera powered off cleanly, owner may perform **at most one** normal power-on on battery (USB unplugged, card untouched, no menu entry) solely to confirm normal stock shooting UI and version display `2.00`, then power OFF cleanly via power switch and report. If boot does NOT reach normal stock UI, apply §9.0 classification rule FIRST (do not cycle power repeatedly). … If owner is UNSURE whether A7 `OK` was pressed or a progress bar ever ran, treat as potential mid-flash power interruption: **do not power on repeatedly, do not touch/reseat card**, report to lead immediately for §9.0 classification.

**Evidence / reasoning:**
- **The premise "NAND never written" is sound conditional on "no A7 OK and no progress bar"**: T-431 §2.4/§3 (`CONFIRMED`) places the first commit-class call at the `eStage=3` OK handler (`0x404990E0 bl 0x40485D00`); `eStage=2/3` before that OK are UI/state-only (the only earlier write is the card staging copy `H:\FW_TEMP.DAT`). The row should cite T-431 explicitly. What is **not** sound is using "camera powered off cleanly" as the gate for the power-on: a camera that auto-powered off after an unnoticed A7 OK could also look "cleanly powered off". The row's uncertainty branch only says "do not power on **repeatedly**" and "report for §9.0" — it does not say **zero** power-ons. A single power-on into a partially written NAND is the dangerous case the row is supposed to prevent.
- **§9.0 trigger mismatch**: §9.0 line 416 says the trigger class is "any **post-install** boot (after A8 install or after B1/B5 boot attempts) that fails to reach the Fujifilm shooting/playback UI after one power cycle". A failed power-on after a **pre-flash** auto power-off is a pre-install stock boot failure, not the §9.0 trigger; the row invokes §9.0 (and thus the elected UART/rear-opening path) for a category it was not written for. The safe disposition is a stop + fresh diagnosis (battery/card/hardware), not the post-install classification path.
- **Phase B gap**: the row's scope is "after A3 … BEFORE the A7 `PowerMsgDrawer` engine-firing `OK`" (Phase A only). The plan has no equivalently pre-declared row for a Phase B auto power-off at the **B4 `PowerMsgDrawer`** before the revert OK, where the candidate is installed in NAND. The row's meaning "camera is genuine stock `2.00`" is false if anyone applies it there (B4 is after A7, so a careful reader should not, but `B4` is also a `PowerMsgDrawer` engine-firing OK and the plan's B4 row only borrows "same mid-update rules as A7 / R-MID" for after OK). Add a separate row so this is not left to inference.

**Concrete replacement text:**
- Rewrite `R-IDLE-PREOFF` observation to say **"Phase A only (candidate not installed; before the A7 `PowerMsgDrawer` engine-firing OK)"**; replace the observation `(e.g. PowerMsgDrawer or eStage=2 idle timeout — observed live at T-498)` with `(T-498 observed one idle auto power-off at PowerMsgDrawer after the owner stepped away ~1 min; the exact timer and whether eStage=2 also times out are not measured)`.
- Pre-declared meaning: cite T-431 and T-430 —
  > RAM-only owner key-swap cleared by the power cycle (T-430 §3.4 model claim; confirmed once at T-498, not guaranteed). **If the owner is certain the A7 engine OK was never pressed and no update progress bar ever appeared**, T-431 §2.4/§3 (`CONFIRMED`: first commit-class call is the `eStage=3` OK handler `0x404990E0 bl 0x40485D00`) establishes that NAND was not written and the camera is genuine stock `2.00` (card root still may hold the T-498 candidate staging copy `FW_TEMP.DAT`; see E5). A3 already ran `rc=0`, so `R-RC1` does NOT apply.
- Required action: replace the two sentences with —
  > **STOP the flash scope of this go — no wrapper re-run on any boot, no update-menu re-entry for install.** **Entry condition for any power-on:** only when the owner is **certain** no A7 OK was pressed and no progress bar ever ran. If the camera powered off cleanly **and** that certainty holds, the owner may perform **at most one** normal power-on on battery (USB unplugged, card untouched, no menu entry) solely to confirm normal stock shooting UI and version display `2.00`, then power OFF cleanly via power switch and report. **If the owner is UNSURE whether A7 OK was pressed or a progress bar ever ran, do NOT power on at all** — leave the camera OFF, do not touch/reseat the card, report to lead immediately for §9.0 classification (potential mid-flash interruption). If the one permitted stock power-on does **not** reach normal stock UI, do **not** cycle power again: this is a **pre-install stock boot failure**, not the §9.0 post-install trigger; leave camera OFF and report to lead for fresh diagnosis (hardware/battery/card first; no UART rescue is authorized by this row). Fresh key-swap/flash requires a NEW offline plan/go + attestation.
- Add a new §6 row **`R-B4-PREOFF`**:
  > **Observation:** Phase B only — any camera power-off or menu idle auto power-off after the candidate is installed (A8/B1) and before the **B4** `PowerMsgDrawer` revert engine-firing OK. **Pre-declared meaning:** the candidate remains installed in NAND; the revert engine (`0x40485D00`) never fired, so the stock revert did not run; power-off clears RAM only. **Required action:** STOP the revert scope of this go; do **not** treat the camera as stock; do not re-enter the menu for another revert under this go (fresh plan/go required). If the owner is certain B4 OK was never pressed and no progress bar ran, the owner may power on once to confirm the candidate UI (or leave OFF and report); if unsure whether B4 OK fired, **do not power on repeatedly** — leave OFF and report for §9.0. (Mirror the B3 CANCEL branch: candidate remains installed; a later revert is a fresh session/go.)

---

### E4 — T-498 `2.00` version-display / final power-OFF is stated as confirmed; the record says it was still pending; "NAND never written" is an inference not labeled as such

**Severity: E — must fix before the owner sees the plan.**

**Plan quotes (lines 133, 685):**
- §3.1: "At T-498 closure the camera booted normally on **stock `2.00`** after the pre-flash idle power-off."
- §14.1: "**Owner explicitly confirmed he never pressed A7 `OK` and camera starts up just fine** (flash engine `0x40485D00` never fired, NAND never written, RAM key-swap cleared by power-off)."

**Evidence:**
- `research/sessions/2027-01-01-t498-sitting-closeout.md` line 26: "Camera subsequently booted normally to Fujifilm UI (owner-verified normal startup; **`2.00` version-display readback and final power-OFF state check requested in closeout exchange**)." The closeout's own header says the camera is "healthy stock `2.00`" as a conclusion, but the explicit readback is listed as pending.
- Linear `XHF-754` (T-498) description: "camera starts up just fine on stock (**2.00 version-display readback + final OFF state confirmation requested in exchange**)." It does **not** record a confirmed `2.00` display or a confirmed final power-OFF.
- The premise "NAND never written" is an **inference** from the owner's "never pressed A7 OK / no progress bar" plus T-431's first-commit location (`0x404990E0 bl 0x40485D00` in the `eStage=3` OK handler). It is a good inference, but it is not a direct NAND readback or a host-log measurement; the plan should say so, matching the plan's own §8/§13.5 style of labeling inferences.

**Why it matters:** The next sitting's S0.1/attestation depends on the current camera/card state. A Tier-3 owner-facing plan should not state an unconfirmed numeric readback and final power-OFF as fact; the owner should confirm both before S0.1. The "NAND never written" statement should be labeled so the owner's go does not treat it as a measured fact.

**Concrete replacement text:**
- §3.1 line 133: replace "At T-498 closure the camera booted normally on stock `2.00` after the pre-flash idle power-off." with:
  > At T-498 close the owner reported normal startup after the pre-flash idle power-off; the numeric **`2.00` version-display readback and final clean power-OFF state were still pending at closeout** (T-498 closeout l.26; `XHF-754`). Confirm both with the owner at the start of the fresh sitting before S0.1; if either is unconfirmed, treat the camera state as unverified and do not proceed.
- §14.1 line 685: replace the parenthetical with:
  > (inference from T-431 §2.4/§3 `CONFIRMED` — first commit-class call is the `eStage=3` OK handler `0x404990E0 bl 0x40485D00`: with no A7 OK and no progress bar, the update engine `0x40485D00` never fired and NAND was not written; this is an inference from the owner's report, not a direct NAND readback. RAM key-swap cleared by power-off is the T-430 §3.4 model claim, confirmed once at T-498, not guaranteed.)

---

### E5 — "Card A zero card-file modification across T-498" is false: A1/A5 priming wrote the candidate staging copy `H:\FW_TEMP.DAT` on the card; the prior `8 PASS` predates it and the preflight ignores it

**Severity: E — must fix before the owner sees the plan.**

**Plan quote (line 133; repeated in the T-498 closeout):**
> **Rev 2.1 Card A carry-over note (updated after T-498 2027-01-01 sitting):** Card A remained seated in the camera with **zero card-file modification** across the entire T-498 sitting — priming copied card `D:\FPUPDATE.DAT` (candidate `579872bb…`) to internal `H:\FW_TEMP.DAT` and never wrote `FPUPDATE.DAT` on the card …

**Evidence:**
- T-431 §4.2: "cancel leaves the already-staged `H:\FW_TEMP.DAT` **on the card** — it is neither deleted nor rewritten" (and `/media/diskh/FW_TEMP.DAT` is the Linux-side path). T-430 §1.1 line 119: "`H:`/`D:` prefix gate to `/media/diskh/` or `/media/diskd/` (**SD-card roots**…)".
- The plan's own §3.2 line 156 says the one-card contingency must "**delete root `FPUPDATE.DAT` AND root `FW_TEMP.DAT`** (if present — `FW_TEMP.DAT` is the staging copy of candidate `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` per T-431 §4.2 … delete it explicitly with **`rm -v /Volumes/<CARD>/FW_TEMP.DAT`** while camera is OFF…)" and §14.2 line 700 says "`FW_TEMP.DAT` + `._FW_TEMP.DAT` + `._FPUPDATE.DAT` removed if present". That is inconsistent with calling `H:\FW_TEMP.DAT` "internal" and the card "zero modification".
- `scripts/patches/t482_session_preflight.py` `check_card` (read-only inspected): `low.startswith("fpupdate")` counts only names starting `fpupdate`; `._FPUPDATE.DAT` is ignored (starts `._`), `FW_TEMP.DAT` is ignored (does not match `fpupdate`/`firmware`/`.brn`). The "prior `8 PASS, 0 FAIL`" was from before T-498 (2026-12-31) and by itself does not describe the current Card A contents; the plan's zero-touch default leaves this stale candidate staging copy in place.
- T-498 ran A1 priming (A1→A2 reached `FIRMWARE FILE IS CORRUPTED`), which is exactly the state-1 `vfsFileCopy(D:\FPUPDATE.DAT → H:\FW_TEMP.DAT)` (T-431 §2.4/§3; T-404). The auto power-off at `PowerMsgDrawer` does not delete it (T-431 §4.3: power-off clears RAM; no unlink; `FW_TEMP.DAT` left).

**Why it matters:** Card A is the only SD card. The plan's zero-touch premise ("leave Card A seated and rely on its prior `8 PASS`") is factually wrong about its current contents; the attestation must not say "zero card-file modification". The stale file is a candidate image copy at root (not `.brn`/`firmware*`, so the standing ban is not violated), and T-431/T-404 show A1 and the boot offer overwrite `H:\FW_TEMP.DAT` from `D:\FPUPDATE.DAT` before verify — but the plan must state the actual card state and decide explicitly whether to leave it (relying on overwrite) or delete it with camera OFF before S0.1. It must also make sure the day-of attestation says the true thing ("zero `.brn`/`firmware*`; T-498 candidate staging copy `FW_TEMP.DAT` present/removed"), not "zero card-file modification".

**Concrete replacement text:**
- §3.1 note: replace "Card A remained seated … zero card-file modification … to internal `H:\FW_TEMP.DAT`" with:
  > Card A remained seated in the camera across the T-498 sitting, but it is **not** byte-untouched: A1/A5 priming wrote the candidate staging copy **`H:\FW_TEMP.DAT` on the card root** (`/media/diskh/FW_TEMP.DAT`; T-431 §4.2 — left on the card by cancel/power-off; T-430 §1.1 `H:` is an SD-card root). Unless the owner removed it after T-498, Card A now holds candidate `FPUPDATE.DAT` **plus `FW_TEMP.DAT`** (and possibly `._FPUPDATE.DAT`/`._FW_TEMP.DAT` AppleDouble sidecars), none of which the preflight's `FPUPDATE*`/`firmware*` checks flag. The prior `8 PASS, 0 FAIL` predates this staging copy and does **not** describe the current card.
  >
  > **Before S0.1, with camera OFF**, the owner should remove Card A and either (a) leave it as-is only if the attestation explicitly records `FW_TEMP.DAT` present and states that A1 will overwrite it from `D:\FPUPDATE.DAT` before verify (T-431/T-404), or (b) preferred: on the host, delete `FW_TEMP.DAT`, `._FW_TEMP.DAT` and `._FPUPDATE.DAT` at exact `/Volumes/<CARD>/…` paths (no globs), run `python3 -B scripts/patches/t482_session_preflight.py --card /Volumes/<CARD> --expect candidate` → `SUMMARY: 8 PASS, 0 FAIL` (`8 PASS` still ignores those files — also run `test ! -e` for each), `diskutil eject`, and reinsert with camera OFF. Record the exact commands/results in the session log. The day-of attestation must say "zero `.brn`/`firmware*`" (still true) and state the actual `FW_TEMP.DAT`/sidecar status, **not** "zero card-file modification".
- §14.1/§14.2: replace the "zero card-file modification" wording with "card untouched by the host; camera staging wrote `H:\FW_TEMP.DAT` on Card A" and keep the one-card reload deletion requirement (already in §3.2). A dated correction note on T-498 (`XHF-754`) is appropriate; do not edit frozen logs.

---

### E6 — §3.3 owner-attestation template omits `Preview` `Cmd+Q` (the new X131 root cause) and omits the plan file SHA

**Severity: E — must fix before the owner sees the plan.**

**Plan quote (line 166):**
> …**owner's refreshed day-of attestation verbatim** (single-card contingency; candidate Card A hash `579872bb…`, stock reload hash `3c1c6629…` while OFF with `FW_TEMP.DAT` deletion and `--expect stock` `8 PASS`; zero `.brn`/`firmware*`; battery full; **Image Capture/Photos quit** and guard suppressor accepted for entire child lifetime — explicitly **not** waiving `icdd`; …)

**Evidence:**
- The new root cause is **`Preview.app`**: `XHF-752` / `XHF-753` / `docs/macos-usb-exclusivity-checklist.md` @ `a9c5148`: owner's 8-hour unified-log analysis found **15/15** Mach activations of `com.apple.ptpcamerad` came from `Preview.app` (0 from `icdd`/photo daemons); `Preview` `Cmd+Q` (never force-kill) is mandatory alongside Image Capture and Photos. The plan adds Preview to §3.1 line 124 and the pre-A3 block line 267, but the **owner attestation template** at line 166 still says only "Image Capture/Photos quit". The T-498 log header did include Preview (the lead added it), but the Rev 2.1 plan's required attestation does not.
- The same line lists "plan's own final commit SHA" but **not the plan file SHA-256**; the T-498 log header included both (`Frozen plan commit SHA` and `Frozen plan file SHA-256`). The go pinning rule/record should name both, as the T-498 practice did.
- The §3.3 required header also says "T-493 validation verdict" but does not mention the T-495 gate test (`31 PASS`) or the Rev 2.1 critic verdict/plan file SHA; the go package should carry them.

**Why it matters:** The day-of attestation is the paper gate the owner signs. If the template omits Preview, a fresh go could be attested with only Image Capture/Photos quit; the `pgrep` checks are host-side but the owner's `Cmd+Q` is a required precondition (the checklist says owner quits all three). The plan file SHA is part of the pinned record; the go must name the finalized file hash as well as the commit.

**Concrete replacement (line 166):**
> …**owner's refreshed day-of attestation verbatim** (single-card contingency; candidate Card A hash `579872bb…`, stock reload hash `3c1c6629…` while OFF with `FW_TEMP.DAT`/`._*` deletion, `test ! -e` checks and `--expect stock` `8 PASS`; zero `.brn`/`firmware*`; **Image Capture, Photos and Preview all quit via `Cmd+Q` — Preview never force-killed — with `pgrep -x` for all three and `pgrep -x ptpcamerad` empty pre-S0.3 and re-checked pre-A2/pre-A3**; battery full; guard suppressor accepted for entire child lifetime — explicitly **not** waiving `icdd`; owner physically at camera for all presses and both ~5-minute burns; understands H13 exclusion, engine-firing OKs and explicit "NEITHER" unrecovered boot-hang risk). The header must also include the **plan file SHA-256** (alongside the plan commit SHA) and the T-495 gate-test result (`31 PASS, 0 FAIL`, re-run on the final Rev 2.1 file or with the byte-identical-block check recorded).

---

### N1 — §1.9 is stale against T-498: n=1 → n=2; "never yet tested under guard" is now false; §3.1 misattributes the 15/15 Preview finding to T-498

**Severity: N — should fix in the same text revision (premise against record).**

**Plan quotes (lines 38, 124):**
- §1.9: "…(n=1 successful S0 open — loop is strong mitigation, not a proof of zero claim window); (b) whether **mid-key-swap internal `link.reconnect` port resets on the priming-refusal screen** during A3 wrapper avoid a respawn/USB race under load (**never yet tested under guard**)."
- §3.1: "…proven live at T-498 where `Preview` caused 15/15 `ptpcamerad` Mach activations…"

**Evidence:**
- T-498 (`3215d79` logs/closeout; `XHF-754`): S0 smoke PASS with zero `EACCES`; A3 guard+wrapper PASS on the **priming-refusal screen** under guard (`t490-v1v3-rev2-20270101-054726.log`: `WRAPPER_RC=0 in 12.0s`, `real_run rc=0 in 11.0s`, `BRN GUARD: PASS` at legs, 6 swap rounds, all hook restores PASS). So the mid-key-swap A3 `link.reconnect` on the refusal screen **was** tested under guard once; "never yet tested under guard" is false, and S0 opens are n=2 (X130 + T-498; X131 failed with Preview running in between).
- The 15/15 Mach-activation attribution is the owner's **2026-12-31** unified-log analysis (`XHF-752`/T-497), not a T-498 observation; at T-498 Preview was quit. T-498 is the zero-EACCES sitting with Preview quit (n=1 for that exact host configuration).

**Concrete replacement text (line 38):**
> **What is now live-proven vs what remains unproven:** S0's steady-state `OpenSession` (`0x1002`) + `brn_guard` on the normal `USB` screen passed at X130 (Preview still running, before X131) and again at T-498 (Preview quit; zero `EACCES`); the A3 guard+wrapper on the priming-refusal screen passed once at T-498 (`rc=0`, 6 swap rounds, zero `EACCES`). **Still unproven live:** (a) repeatability across future sittings/boots and whether a demand-driven `ptpcamerad` respawn between the point-in-time `pgrep`/`0.3 s` quiet check and `link.reconnect` or port-reset re-enumeration can still cause `EACCES` (n=2 S0 opens; T-498 Preview-quit configuration is n=1 — the SIGKILL loop is strong mitigation, not a proof of zero claim window); (b) repeatability of the A3 wrapper on the priming-refusal screen (tested once under guard at T-498; the exact respawn race remains unproven).

**Concrete replacement text (line 124):**
> Quit **Image Capture**, **Photos** and **Preview** completely via owner `Cmd+Q` (never force-kill Preview — unsaved annotations; see standing `docs/macos-usb-exclusivity-checklist.md` @ `a9c5148`; the owner's 2026-12-31 unified-log analysis — `XHF-752`/T-497 — attributed 15/15 `ptpcamerad` Mach activations to `Preview.app`, 0 to `icdd`/photo daemons; T-498's zero-EACCES sitting with `Preview` quit is the live confirmation, n=1 for the Preview-quit configuration).

---

### N2 — One-card host prep: actor/authority is ambiguous (`AGENTS.md` owner-action rule), "deterministic script only" is unpinned, and `8 PASS` does not verify `FW_TEMP.DAT`/`._*` deletion

**Severity: N — should fix / clarify in the go package; no camera-side pin change.**

**Plan quote (line 700):**
> **Clarification recorded for lead execution of one-card prep (host mechanics only, no camera/protocol change):** lead runs the file deletions/copy/preflight on the mounted `/Volumes/<CARD>` via deterministic script only after camera is verified OFF and card volume mounted, verifies zero `.brn` and zero `firmware*` across full filesystem (covered by `8 PASS` walk) and that no extra `FPUPDATE*` remains, then runs `diskutil eject /Volumes/<CARD>` and confirms volume unmounted before telling owner to reinsert while camera OFF.

**Evidence / checks:**
- `AGENTS.md` line 41: "**Building is allowed; deploying is the owner's.** … **Copying an image to a card or starting an update is an owner action**, each time, after the review below." §14.2 says the **lead** runs the copy of the stock image to the card. The owner's T-498 attestation (d) accepted the single-card contingency procedure, but did not explicitly assign the lead the image copy; a fresh go must either have the owner do the copy or explicitly authorize the lead's host-only copy. All physical card removal/insertion must be the owner's (camera OFF).
- "Deterministic script only" has no pinned path/SHA and no command block; §3.2 line 156 gives a manual `rm -v /Volumes/<CARD>/FW_TEMP.DAT`. For the only SD card, pre-declare exact commands (no globs), with `test ! -e` guards and logged stdout.
- Verified `scripts/patches/t482_session_preflight.py` `check_card` (`--expect stock`) 8 checks: zero walk errors, zero `.brn`, zero `firmware*` (prefix `low.startswith("firmware")`), exactly one `FPUPDATE*` (prefix `low.startswith("fpupdate")`; `._FPUPDATE.DAT` is ignored), root SHA == stock `3c1c6629…`, root size == 165,795,434, non-empty `EnablePTPAP.txt`, ≥1 `.jpg`. It **does not check** `FW_TEMP.DAT` or `._*` sidecars; `8 PASS` alone cannot prove they were deleted. The plan's sentence "verifies zero `.brn` and zero `firmware*` … (covered by `8 PASS` walk) and that no extra `FPUPDATE*` remains" is true for those three, but the lead must separately `test ! -e` for `FW_TEMP.DAT`, `._FW_TEMP.DAT`, `._FPUPDATE.DAT`.
- `._FPUPDATE.DAT` is ignored by the preflight and benign per Sitting-2 precedent; `FW_TEMP.DAT` is ignored too (and per E5 may be on Card A from T-498). Neither is `.brn`/`firmware*`.

**Concrete replacement text:**
> **One-card host prep (owner + lead roles):** the **owner** performs all physical card removal/insertion with camera OFF. If the lead is to run the host-side `rm`/`cp`/preflight, the fresh owner go must explicitly authorize that host-only stock-image copy (AGENTS.md: copying an image to a card is an owner action); otherwise the owner runs the copy. Lead runs only after the owner confirms camera OFF and the card is mounted, using exact paths (no globs): `test ! -e` for the optional files; `rm -v /Volumes/<CARD>/FPUPDATE.DAT`; `rm -v /Volumes/<CARD>/FW_TEMP.DAT` if present; `rm -v /Volumes/<CARD>/._FPUPDATE.DAT` and `._FW_TEMP.DAT` if present; `cp firmware/original/2.00/FPUPDATE.DAT /Volumes/<CARD>/FPUPDATE.DAT`; `test ! -e /Volumes/<CARD>/FW_TEMP.DAT` and sidecars; `python3 -B scripts/patches/t482_session_preflight.py --card /Volumes/<CARD> --expect stock` → `SUMMARY: 8 PASS, 0 FAIL`; `diskutil eject /Volumes/<CARD>` and confirm unmounted; record stdout verbatim. `8 PASS` covers zero `.brn`, zero `firmware*`, exactly one `FPUPDATE*` and the stock SHA/size, but **does not** cover `FW_TEMP.DAT`/`._*` — the separate `test ! -e` checks are required. Never `rm` any repo `firmware*` path; every path is under `/Volumes/<CARD>/`.

---

### N3 — Pre-A3 `pgrep` gate runs after USB attach and cannot undo an app that already claimed the interface; add pre-A2 checks

**Severity: N — should fix.**

**Plan references:** A2 line 306 ("Plug USB cable into Mac with THIS screen showing"); §3.3 line 267 (pre-A3 block: "re-run read-only `pgrep -x "Image Capture"`, `pgrep -x Photos` and `pgrep -x Preview` … ALL three must print nothing (fail closed before A3 prep if any non-empty: ask owner to `Cmd+Q` that GUI app while camera stays untouched at post-A2 refusal/`USB` screen…").

**Evidence / reasoning:** The X131 mechanism is `Preview` activating `com.apple.ptpcamerad` via Mach demand (the 78 ms spawn after the log line; `XHF-752`). The A2 USB attach is the moment a GUI app (or macOS auto-open) can spawn `ptpcamerad`/claim the interface. The plan's pre-A3 check is after USB is connected; if an app is non-empty, the owner quits it while the camera is at the refusal/`USB` screen, but if it already opened a PTP session or triggered a respawn, quitting afterward may not leave the interface clean. The standing checklist has pre-S0.3 checks and a pre-A3 recheck; the plan should also check **immediately before plugging USB at A2** (and record `pgrep -x ptpcamerad` pre-A3 per checklist item 4).

**Concrete replacement text:**
> Add to A2/A3: **Before plugging USB at A2** (camera at the refusal screen, cable still out), re-run `pgrep -x "Image Capture"`, `pgrep -x Photos`, `pgrep -x Preview` and `pgrep -x ptpcamerad`; all must print nothing. If any is non-empty, do not plug: ask owner to `Cmd+Q` (Preview never force-killed), wait, and re-check. At A3, record the three GUI-app results **and** `pgrep -x ptpcamerad` status (informational per checklist item 4) in the `$LOGA3` pre-launch note. If a GUI app was running when USB was attached or `ptpcamerad` is alive at A3, treat the host state as not clean; quit/re-check; if the wrapper then fails, follow the existing fail-closed STOP rows — do not assume the interface is clean because the app was quit after attach.

---

### N4 — §1 "What was NOT emulated or tested" should carry the new host/Preview, idle-timeout and one-card-reload caveats

**Severity: N — needed to satisfy the false-confidence go rule completely.**

**Evidence:** §1 lines 26–40 are unchanged from `2d01372`; §14.1/§14.2 add the T-498 facts but §1 (the plain "What was NOT emulated or tested" block near the top required by the owner's 2026-12-30 rule) does not mention:
- `Preview`/X131 host attribution and that `pgrep` is **point-in-time**, not a lock; the full-lifetime `-KILL` loop is the only continuous defense; T-498 Preview-quit configuration is n=1 (X130 was Preview-running, X131 failed Preview-running).
- The idle auto power-off is **one owner-observed event** at `PowerMsgDrawer` after ~1 min; the exact timer and `eStage=2` behavior are not measured; the zero-idle rule is procedural, not firmware-enforced.
- The **one-card Phase B stock reload has never been executed live** (T-498 closed pre-Phase B); only host preflight and the T-431/T-404 staging model exist; the lead's host card prep is host-only and not camera-tested.
- The T-498 `2.00` readback/final power-OFF were pending at closeout (E4).

**Concrete replacement:** Add to §1 (or a clearly near-top sub-list):
> **Rev 2.1 host/preview/unmodeled additions:** (a) The `Preview.app` → `com.apple.ptpcamerad` Mach-demand root cause (XHF-752/T-497) is host-log attribution; the `Cmd+Q`/`pgrep` checks are point-in-time, not a lock; the full-lifetime `-KILL` loop is the only continuous defense; T-498 zero-EACCES is n=1 for the Preview-quit configuration (X130 passed with Preview running; X131 failed with Preview running). (b) The T-498 idle auto power-off is one owner-observed event at `PowerMsgDrawer` after ~1 min; the exact idle timer and whether `eStage=2` also times out are not measured; the zero-idle A6→A7 rule is procedural, not firmware-enforced. (c) The one-card Phase B stock reload has never been executed live (T-498 closed pre-Phase B); only `--expect stock` host preflight and the T-431/T-404 staging model exist; the lead's host card prep is host-only and not camera-tested. (d) T-498 closeout left `2.00` readback and final power-OFF requested, not confirmed; confirm before S0.1.

---

### N5 — `tests/t495_s0_gate_test.py` hardcodes `PLAN_REL` to the parent plan; Rev 2.1's blocks are byte-identical (verified) but the test does not exercise the new file

**Severity: N — update after freeze so the test protects the actual frozen plan.**

**Evidence:**
- `tests/t495_s0_gate_test.py` line 26: `PLAN_REL = "research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md"`.
- I extracted all three ```sh blocks from `2d01372` and `78dff98` and compared: all three **byte-identical** — SHAs `8057cedc1fb303f479ebdedb9653aaf8640313bce7c4596ff10483dae67abbef` (S0 main), `8fb794189b7a109a3f7035f8761a484bafa82dc89bfaa7e36971d00aec8cce41` (retry), `3d19e0f3f52024d1a0fba2006e11e6831759d9a16c4ee6a8b35b0f68ee6c2880` (A3 guard); ran `/usr/local/bin/python3 -B tests/t495_s0_gate_test.py` → `SUMMARY: 31 PASS, 0 FAIL`, rc 0. The plan's §14.1 claim "verified programmatically; therefore applies unchanged" is logically correct, but the test output is from the **parent file**, not Rev 2.1.
- If the lead fixes E1–E6 in a new plan commit, the test should point at the final Rev 2.1 path (or add a block-equality test against `2d01372`) and be re-run; otherwise a future edit to the Rev 2.1 file could break the snippets while the test still passes on the parent.

**Concrete replacement:** After freezing the corrected Rev 2.1 plan, change `PLAN_REL` to the new file path (or add a check comparing the three `sh` blocks to `2d01372`'s) and record `31 PASS, 0 FAIL` in the go package. No blocker if no further plan edits after freeze.

---

### N6 — "eStage=2 idle timeout — observed live at T-498" and "~1 min" are stated more precisely than the record supports

**Severity: N — wording accuracy.**

**Plan quote (line 368 / line 310):** "e.g. `PowerMsgDrawer` or `eStage=2` idle timeout — observed live at T-498"; "T-498 showed idle menu auto power-off fires on `PowerMsgDrawer` after ~1 min of no presses".

**Evidence:** T-498 closeout l.26/32 and Linear `XHF-754` record **one** event: owner stepped away ~1 min and the camera auto-powered off on `PowerMsgDrawer`; no `eStage=2` timeout was observed and no timer was measured. "~1 min" is an owner observation, not a measured timeout.

**Concrete replacement:** Say "T-498 observed one idle auto power-off at `PowerMsgDrawer` after the owner stepped away ~1 min; the exact idle timer and whether `eStage=2` also times out are not measured; treat any confirm/drawer screen as time-limited and do not leave it idle."

---

### N7 — `R-IDLE-PREOFF` should cite T-431 for "NAND never written" and T-430 §3.4 for the RAM-key-swap model caveat

**Severity: N — provenance/completeness.**

**Plan quote (line 368):** "RAM-only owner key-swap cleared by power cycle back to stock RAM. If A7 engine `OK` was never pressed and no update progress bar ran, **NAND was never written** — camera is genuine stock `2.00`."

**Evidence:** T-431 §2.4/§3 (`CONFIRMED`) is the primary evidence for the first commit-class call at `eStage=3` OK (`0x404990E0 bl 0x40485D00`); the plan's §5 line 374 already says power-cycle restore is "model claim T-430 §3.4, consistent with prior recoveries — stated not guaranteed". The row states the RAM-clear as fact and does not cite T-431.

**Concrete replacement:** Add to the row: "(T-431 §2.4/§3 `CONFIRMED`: first commit-class call is the `eStage=3` OK handler `0x404990E0 bl 0x40485D00`; `eStage=2/3` before that OK are UI/state-only; the only earlier write is the card staging copy `H:\FW_TEMP.DAT`.) Power-cycle restore of stock RAM is the T-430 §3.4 model claim, confirmed once at T-498, not a guarantee."

---

## Checklist results (all 10 items)

1. **Premises against the record — FINDING.** Script/image pins and the three §3.3 `sh` blocks are independently verified unchanged from `2d01372` (E1/E5/N5 details below); T-498 S0/A3 logs match §14.1's claimed PASSes. But E1 (stale Status), E4 (T-498 `2.00`/final-OFF overclaim), E5 ("zero card-file modification" false; `FW_TEMP.DAT`), N1 (§1.9 n=1 / "never yet tested under guard" false), N6 (idle observation overstated), N7 (T-431/T-430 citations) are premise defects. The `R-IDLE-PREOFF` "NAND never written" premise is **grounded conditionally** by T-431 (`eStage=3` OK is first commit) but is stated too flatly and its power-on gate is too weak (E3). No cited CONFIRMED was found to be actually PROVISIONAL except the T-498 "stock 2.00" reading and the `R-IDLE-PREOFF` RAM-clear/stock conclusion (which are inferences/owner reports; E4/N7). T-498's go is closed per §6/§14 and `XHF-754`; the Status line omits it (E1).
2. **The state the experiment runs in — FINDING.** S0 runs on the normal post-attach `USB` screen from a fresh cold boot before `MENU → Firmware Update`; A3 runs on the priming-refusal `USB` screen; `pgrep`/`ptpcamerad` prechecks exist; T-498 showed the state works. But the current camera final power-OFF/`2.00` readback is unconfirmed (E4); Card A's current contents include a T-498 candidate `FW_TEMP.DAT` staging copy not covered by the prior `8 PASS` (E5); the pre-A3 `pgrep` check is after USB attach and has no pre-A2 check (N3); `R-IDLE-PREOFF`'s "powered off cleanly" gate does not ensure the state it assumes (E3). The trigger (A7 OK at `eStage=3`) can fire only on the expected drawer; the plan now needs a wrong-screen branch (E2).
3. **Conclusions vs evidence — FINDING.** E3: "at most one power-on" does not follow from "camera powered off cleanly" without owner certainty; §9.0 is misapplied to a pre-install boot; Phase B `B4` pre-off is not pre-declared. E4: "NAND never written" is an inference from T-431 + owner report; "stock 2.00" was not confirmed at closeout. E2: the `<5 s` rule's outcome (engine fire) can be produced by a double-press/wrong-screen OK; the design must separate it. The rest of the plan's pre-declared outcomes are well controlled (S0 4-clause gate, A3 pass criteria, R-RC1/R-WEDGE, §9.0/§9.2 preconditions).
4. **Controls and observation windows — PASS with notes.** S0 smoke + 4-clause checker + A3 guard/wrapper + `R-SMOKE-*` rows are unchanged and controlled; T-498 logs verify S0 and A3. The single power-on in `R-IDLE-PREOFF` is a convenience check, not a control for "no NAND write" (T-431 is the control); the idle observation window is one ~1 min owner event, not a measured timer (N6). The `<5 s` target is shorter than the ~1 min window (over-tight, not under-watched); 10–15 s is ample (E2).
5. **Misreadable outcomes — FINDING.** E2 (double-press/wrong-screen OK at `eStage=3` fires the engine; no branch), E3 (`R-IDLE-PREOFF` can be triggered by an unnoticed A7 OK/mid-flash interruption — the uncertainty branch doesn't forbid the one power-on; Phase B `B4` misread), E5 (`8 PASS` with `FW_TEMP.DAT`/`._*` still present; "zero card-file modification"), N2 (lead/owner copy authority; `8 PASS` doesn't cover `FW_TEMP.DAT`/`._*`). The T-495 `0x2001`/`0x200a` allowlist and S0 exit partition are unchanged and correct; the S0-GATE lines don't self-contaminate the partition (prior critique).
6. **Harness and emulator assumptions — PASS with N5.** No new emulator/harness values; the T-495 test 31 PASS on parent; the 3 `sh` blocks are byte-identical (verified); the test's `PLAN_REL` hardcodes the parent, so re-run it against the final Rev 2.1 file after freeze (N5). Preflight `check_card` semantics verified read-only: 8 checks, `firmware*` prefix, `FPUPDATE*` prefix ignoring `._FPUPDATE.DAT`, `FW_TEMP.DAT` ignored (E5/N2). No Failure X114-style value injection introduced by the delta.
7. **Hidden callers and runtime dispatch — N/A / PASS.** No new camera code or "0 callers"/"unreachable" claim in the delta; the version-gate caller census is bounded and unchanged; the T-431 state-machine mapping supports the `eStage=2`/`eStage=3` flow; no runtime-dispatch change. The `.brn` guard and pinned wrapper/driver are unchanged.
8. **Tier and rules — FINDING.** This is a Tier-3 flash proposal prepared offline; it requires a fresh owner go + attestation and a fresh `plan-critic` verdict on the exact final commit (E1). E6 omits `Preview` from the owner attestation and the plan file SHA. N2 raises the `AGENTS.md` "copying an image to a card is an owner action" boundary for the lead-run one-card stock copy and the unpinned "deterministic script". N3 places the pre-A3 `pgrep` gate after USB attach (needs pre-A2). No `.brn`/`firmware*` rule is relaxed; no vendor ops `0x1021–0x1026`; no `0x1027 [0,0x400)` writes; H13 exclusion and NEITHER risk gate unchanged; CodeSentry fence (§7) unchanged; no armed state left during normal use. All six active script/image pins remain byte-identical to the validated `6554eda`/`4e61e6a`/`d10315c` state.
9. **Failure modes and recovery — FINDING.** E3: the new `R-IDLE-PREOFF` power-on branch must be zero-power-on when the owner is unsure; the pre-install boot failure is not the §9.0 post-install trigger; add `R-B4-PREOFF` for Phase B before the revert OK. E5: Card A's stale `FW_TEMP.DAT` is a card state (not NAND), overwritten before verify by A1/T-431/T-404; still must be recorded/deleted. No new payload/modification; the key-swap is RAM-only and cleared by power-off; H13 does not cover the NEITHER class and the plan says so. The single power-on is recoverable by a power cycle if stock; if mid-flash, the NEITHER class has no rescue and the owner must accept it (top risk flag).
10. **Cost — PASS.** The cheapest path: text-only plan fix, offline `t495` test / block-hash check, read-only preflight code inspection, and existing T-498 logs; no new live test is needed for this delta. The pre-A2 `pgrep` check is cheap and directly targets the X131 mechanism. The fresh sitting's S0/A3 already have the validated gates.

---

## Claim verification (mechanical/offline checks)

- **Commit/file:** `git status --porcelain` empty; HEAD `78dff98`; `git show 78dff98 --stat` adds only `research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md` (700 lines). `git show 78dff98:… | shasum -a 256` == `9ee23bb6553d0824d7413e1184b2e0620ae2c84bedaf491e7f5658b5b3bfbb8c` == worktree file.
- **Parent:** `git show 2d01372:research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md | shasum -a 256` == `fb700b14bc33c02b67916e7dc455f02b24161fe61c8ba217398b74a774e33172` (matches lead's reported hash). Diff `2d01372` vs `78dff98` plan: only line 1 title, §3.1 (line 124 + Card A note line 133), §3.3 (new pre-A3 block line 267), A6/A7 (lines 310–311), §6 budget note (line 354), new `R-IDLE-PREOFF` (line 368), and §14 (lines 679–700). **Status line 3 and Lineage line 4 unchanged** (E1).
- **Pins re-hashed on disk (2027-01-01):** candidate `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` (165,795,434 B), stock `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (165,795,434 B), guard `1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811`, smoke `a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3`, wrapper `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85`, driver `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8`, `flash_gate.py` `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0`, preflight `691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d`. All match §2 tables.
- **`sh` blocks:** 3 blocks in each file; all byte-identical, full SHA-256:
  - S0 main block: `8057cedc1fb303f479ebdedb9653aaf8640313bce7c4596ff10483dae67abbef`
  - `R-SMOKE-PRELINK` retry block: `8fb794189b7a109a3f7035f8761a484bafa82dc89bfaa7e36971d00aec8cce41`
  - A3 guard block: `3d19e0f3f52024d1a0fba2006e11e6831759d9a16c4ee6a8b35b0f68ee6c2880`
- **T-495 gate test:** `/usr/local/bin/python3 -B tests/t495_s0_gate_test.py` → rc 0, `SUMMARY: 31 PASS, 0 FAIL`; test SHA-256 `405c7ca81b8be01b3fcb2aa018f44033032a65c5bb371c423f0192d8a94d6a17`; `PLAN_REL` hardcodes the parent path (N5). Test creates no repo files; `git status` remained clean.
- **T-498 logs/closeout:** `t490-s0-smoke-20270101-053400.log` shows `SMOKE PINS PASS`, `SMOKE PRE-LINK DAEMONS QUIET`, `OpenSession OK (tid 1)`, `BRN GUARD: PASS` (27 objects), `SMOKE PASS`, `S0-GATE PASS` ×4, `smoke_outer_rc=0 s0_gate_checker_rc=0`; `t490-v1v3-rev2-20270101-054726.log` shows pre-A3 `pgrep` empty for Image Capture/Photos/Preview (lines 140–144), `real_run rc=0 in 11.0s`, `WRAPPER_RC=0 in 12.0s`, `OPERATOR POST-RUN guard exit code = 0`; `t490-console-rev2-20270101-054726.log` shows `session complete: swap legs + re-read + double-read verified (6 swap rounds, all payload_status=1, all hook restores PASS)` and `BRN GUARD: PASS` at legs; `t490-guard-stdout-20270101-054726.log` shows `WRAPPER_RC=0 in 12.0s`; the 5 logs are at `3215d79`.
- **T-498 closeout:** line 26 says camera booted normally to Fujifilm UI, owner-verified normal startup; `2.00` version-display readback and final power-OFF state "requested in closeout exchange". Line 30-32 confirms A3 `rc=0`, no second wrapper, fresh amendment lesson. This supports E4/E5.
- **T-431/T-430/T-405/T-404:** T-431 §2.4/§3 confirms `eStage=2` OK re-runs the version gate and draws `PowerMsgDrawer`; `eStage=3` OK is first commit (`0x404990E0 bl 0x40485D00`); cancel/Return at eStage 2/3 → `eStage=6` `CancelDrawer`; §4.2 says `H:\FW_TEMP.DAT` left on the card; T-430 §1.1 line 119 says `H:`/`D:` are SD-card roots; T-405 line 63 maps `H:`→`/media/diskh/`; T-404 lines 136–137 confirm the `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` copy (`vfsFileCopy`, `0x405AE058`) followed by cross-core verify of `H:\FW_TEMP.DAT` (`0x405AE068`). Supports E3/E5/N7.
- **Preflight code (`scripts/patches/t482_session_preflight.py`):** `check_card` returns 8 checks (walk errors, zero `.brn`, zero `firmware*`, exactly one `FPUPDATE*` at root, SHA == expected, size, non-empty `EnablePTPAP.txt`, ≥1 `.jpg`). `low.startswith("firmware")` and `low.startswith("fpupdate")`; `._FPUPDATE.DAT`/`._FW_TEMP.DAT`/`FW_TEMP.DAT` are ignored; `EnablePTPAP.txt` is checked non-empty only (not its SHA). Supports E5/N2.
- **Linear read-only:** `XHF-754` (T-498, Done) — T-498 description confirms S0/A3 PASS, pre-flash auto power-off, no A7 OK, "2.00 version-display readback + final OFF state confirmation requested in exchange", go closed. `XHF-752` (Failure X131, Done) — owner's 15/15 `Preview.app` Mach attribution; `XHF-753` (T-497, Done) — owner skipped SIGSTOP-`icdd` proposal, keep `2d01372` pins; `XHF-750` (T-495, Done) — gate-only scope; `XHF-749`/`XHF-746`/`XHF-741` — X130/X129/X128 history. No Linear entities were modified.

---

## What a fresh owner go message on Rev 2.1 must include (exact checklist)

The final plan must be re-frozen after E1–E6 fixes; the go message must name **that** final commit (not `78dff98`) and its plan file SHA-256. The message must contain, at minimum:

1. **Exact plan commit SHA (40-char)** and **plan file SHA-256** of the final Rev 2.1 plan; explicit statement that all prior goes (`de7452b`, `ffc70c8`, T-498's 2027-01-01 go on `2d01372`) are **CLOSED/dead** and this is the only live authorization.
2. **All six active pins** + floor/preflight:
   - signed candidate `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4`
   - genuine stock `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`
   - guard `1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811`
   - smoke `a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3`
   - wrapper `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85`
   - driver `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8`
   - (also `flash_gate.py` `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0` and preflight `691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d` if the go package lists them; the plan's §3.3 header lists all §2.1–§2.3 pins).
3. **Actual sitting date (YYYY-MM-DD)** — no literal `<YYYY-MM-DD>`/`<2027-01-01>` placeholder in the recorded go/attestation.
4. **Owner at the camera, full battery** confirmed before S0.1 and again at A5/A6; owner stays at the camera continuously from A5 confirm through A7 OK and the entire ~5-minute update + reboot.
5. **`Preview` attestation:** Image Capture, **Photos and Preview** all quit via owner `Cmd+Q` (Preview never force-killed); `pgrep -x` for all three plus `pgrep -x ptpcamerad` empty pre-S0.3, re-checked pre-A2 and pre-A3; guard/smoke full-lifetime suppressor accepted; explicitly **no `icdd` waiver**.
6. **Single-card contingency:** owner has only Card A; camera OFF for every card operation; T-498 candidate `FW_TEMP.DAT` (+ `._FW_TEMP.DAT`/`._FPUPDATE.DAT`) status/removal acknowledged; stock reload requires `FW_TEMP.DAT`/sidecars deleted, `cp` of stock `3c1c6629…` to root `FPUPDATE.DAT` (owner action or explicit lead host-copy authorization), `test ! -e` checks, `--expect stock` `8 PASS`, clean `diskutil eject`, reinsert while OFF.
7. **Risk acceptances:** explicit "NEITHER" unrecovered boot-hang risk; H13 exclusion; engine-firing OKs (A7, B4); §9.0/§9.2 rescue election/conditions; no `.brn`/`firmware*` on any card; no vendor ops `0x1021–0x1026`; no `0x1027 [0,0x400)` writes; `R-IDLE-PREOFF`/`R-B4-PREOFF` rules; max-2 S0 smoke budget, wrapper once per boot, second wrapper only via unchanged `R-RC1`; no `SIGSTOP icdd`/`launchctl kickstart` revival.
8. **Current-state confirmations:** camera `2.00` version display and final clean power-OFF confirmed (E4); Card A current contents (`FW_TEMP.DAT`/sidecars) confirmed (E5); `Preview`/Image Capture/Photos/`ptpcamerad` status confirmed.

---

## What I could not check, and why

- **No live camera/USB/card:** camera may be ON or OFF at the owner's desk; I did not touch USB, run smoke/guard/wrapper, mount Card A, or inspect its contents. Whether Card A currently holds `FW_TEMP.DAT`, whether the `2.00` display was read back, and whether the camera is currently OFF are **unverified by me**; E4/E5 are based on the committed record (T-431/T-498 closeout/`XHF-754`), and the fresh sitting's day-of attestation/S0.1 must confirm them.
- **No T-483 / T-493 re-run:** I did not re-run `flash_gate.py` or the T-483/T-493 suites; I re-hashed the exact pins and read the prior reports. I ran only the offline `tests/t495_s0_gate_test.py` (31 PASS, rc 0) against its hardcoded parent plan path; I independently verified the three Rev 2.1 `sh` blocks are byte-identical.
- **No live idle-timer measurement:** the `~1 min` / `eStage=2` behavior is from the owner's T-498 report and closeout prose; I did not measure the firmware idle timer.
- **No `Preview` unified-log access:** the 15/15 `Preview.app` attribution is from the committed record (`XHF-752`/T-497/checklist @ `a9c5148`); I did not re-read the macOS unified log. I accept the owner's attribution as record.
- **No preflight on a mounted card:** I verified `check_card` by code inspection only (no card mounted); the `8 PASS` semantics and `._`/`FW_TEMP.DAT` handling are from the script text. The plan's claim about `--expect stock` `8 PASS` covering `.brn`/`firmware*`/`FPUPDATE*` is correct; the separate `FW_TEMP.DAT`/`._*` coverage gap is N2/E5.
- **No Linear writes:** read-only retrieval of `XHF-754`, `XHF-752`, `XHF-753`, `XHF-750`, `XHF-749`, `XHF-746`, `XHF-741`; no issue/comment/label/status changes.

---

*End of critique. The review is of `78dff98`; the lead should fix E1–E6 (and N1–N7 as appropriate), re-freeze a new Rev 2.1 plan commit, record the new commit + plan file SHA, and obtain a fresh `plan-critic CONVERTED READY` on that exact commit before asking the owner for the Tier-3 go.*
