# T-502 — Plan-critic promotion review and written dispositions (`Finding F127` & `Finding F128`)

**Date:** 2027-01-01
**Base commit reviewed:** `0341e6ba2fb7757bd4bf102011007b6bbb7ca144` (6 immutable sitting logs at `d9bec20fe8fbe4ffded96e508645e9ae412d0e8b`, all 6 SHA-256s independently re-hashed and matched verbatim).
**Critic scope:** Fresh-context read-only review of proposed `Finding F127` (V1+V3 closed-camera proving round trip from `T-500`) and `Finding F128` (macOS host PTP USB exclusivity / `Preview.app` RCA / `T-493` `-KILL` suppression across `T-498` & `T-500`).
**Verdict:** Initial `EDITS REQUIRED` (`E1`–`E4` blocking, `N1`–`N5` non-blocking) → **ALL 4 blocking points and ALL 5 non-blocking notes ACCEPTED and applied below** → ready for Linear promotion.

---

## 1. Fresh-context `plan-critic` findings (`E1`–`E4`, `N1`–`N5`)

### Blocking findings
- **E1 (F127 — stage-coverage boundary):** Calling the `T-469` pipeline "live-proven" without scoping overclaims coverage: `579872bb…` perturbed **only** stage 29 (`0x40000BA4`: `0x9677 → 0x9671`), container `0x1FC`, and (indirectly, without NAND readback) updater-written `+0x44` (`0x3FA3 → 0x3F9D`). Stages **9, 11 (incl. hole `[0x4C59, 0x56D1)`), 23, 28, and 32** remained stock-identical (`0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0xB757`) and were NOT live-tested by `T-500`.
- **E2 (F127 — offset domains, byte counts, signing attribution, `.text` edit vs cave):**
  1. Offset domains were mixed (`0x1FC` container vs `0x9A0`/`0xBA4`/`0x486228` APP-slice vs unlabeled `V` slot); `AGENTS.md` requires explicit domains and end-exclusive ranges.
  2. Byte counts disagreed (`2-APP-byte edit` vs 3 changed APP bytes: **2 functional APP bytes** `V1`+`V3` + **1 builder-recomputed stage-29 table LSB** `0xBA4` = 3 APP bytes, + 1 container LSB `[0x1FC, 0x1FD)` + 256 B signature `V` `[0x09E1D16A, 0x09E1D26A)` = 260 B container diff).
  3. Credit **T-469** for the unsigned build (`f9d4cedf…`) and **T-482** for owner-signature splicing (`579872bb…`) — `t469_build_6stage.py` does not sign and its `verify` refuses signed images on the sanctioned V-slot.
  4. Distinguish accurately between a 1-byte **in-place `.text` instruction edit** (`V3` at `0x40486228`, inside CodeSentry Region 0 `[0x40001820, 0x40D5EFD0)`, consistent with F119's write-monitor-only model) and multi-instruction **`.text` code caves** (reclaiming zero space, T-474 Card 4 open runtime-unused question, branch trampolines — still unproven live).
- **E3 (F128 — remove misnamed `CloseSession (0x1014)` camera claim):** `tools/h12/sidc-write.py:101` sends opcode `0x1014 []` under the label `CloseSession`, whereas ISO 15740 and APP's dispatcher (`T-206`) map `0x1003` to `CloseSession` and `0x1014` to `GetDevicePropDesc`. Moreover `0x200a` was observed since `2026-12-01` across 15+ captures and is unrelated to macOS host USB exclusivity. **Drop Claim 4 from F128** (keep at most a brief operational footnote on the `T-495` S0 gate allowlist, never claiming `0x1014` is ISO 15740 `CloseSession`).
- **E4 (F128 — causal precision, handler disposition, `log show` provenance, `icdd` live ownership `UNKNOWN`):**
  1. Change `"ignores SIGTERM"` → `"does not exit on user SIGTERM (internal handler disposition not isolated)"` (matching `Failure X129`); explicitly state `T-493` `-KILL` suppresses **both `icdd` and `ptpcamerad`** and note `default_killall_fn` discards nonzero exit codes.
  2. Change `"eliminated Errno 13 (EACCES)"` → `"achieved zero Errno 13 (EACCES) across two consecutive live sittings (T-498, T-500; 4/4 live opens: S0 attempt 1/1 + A3 attempt 1/3 each)"` (combined bundle — quitting `Preview` without `-KILL` was never tested live).
  3. Explicitly state provenance of `15/15` (`owner-reported read-only log show summary over 8 h on 2026-12-31; two verbatim lines quoted in docs/macos-usb-exclusivity-checklist.md @ a9c5148, raw transcript/predicate not committed; corroborated by T-497 C1 PID 59750 timestamp 18:44:15 and independent read-only pgrep check`), scope the `Preview` quit test to camera OFF/unplugged, and explicitly state that live camera-attached USB handle ownership (`icdd` vs `ptpcamerad`, T-497 Q1) remains **`UNKNOWN`** and the `dev.reset()` race mechanism remains **`PROVISIONAL`**.

### Non-blocking notes
- **N1 (F127):** Clarify that **all** on-camera LCD screens and test photos in `T-500` (A5, A8, B0, B2/B3, B5, C0, C1) are owner eyewitness reports (no phone photos committed), while S0.0/S0.4/A3/B0/C2 are machine-logged (`d9bec20`); positively note Card A's `.jpg` count rose `25 → 26` between S0.0 (`t499-host-prep-20270101-063440.log:18`) and B0 (`:59`).
- **N2 (F127):** Record concisely (a) A8 showed a `"turn off the camera"` completion screen (manual power-off → cold boot) whereas B5 self-rebooted, and (b) B0 `t498_card_prep.py --mode reload-stock` exited `rc=4` on macOS `fcopyfile`-created `._FPUPDATE.DAT` after SHA-verifying stock, completed host-only with `xattr -c` + `os.unlink` + `--expect stock` `8 PASS` + `diskutil eject` (follow-up `T-501`).
- **N3 (F127):** Cite both `T-500` (`XHF-756`) and the committed `t499`-prefixed report/log filenames (`T-499` / `XHF-755` is the offline plan-prep task); align firewall text with `Finding F126`.
- **N4 (F128):** Record `macOS 26.6 (SIP-enabled)` host baseline (`T-497-offline-suppression-rca.md:187,282`).
- **N5 (F128):** Note pre-A3 `pgrep` logged 3 GUI apps empty on `T-498` (`t490-v1v3-rev2-20270101-054726.log:142-144`) and all 4 incl. `ptpcamerad=''` on `T-500` (`t490-v1v3-rev2-20270101-063916.log:242`).

---

## 2. Written Dispositions

| ID | Disposition | Applied in final Finding text |
|---|---|---|
| **E1** | **ACCEPTED** | Added explicit stage-coverage boundary in F127 title and scope limits: live-tested stage-29 recomputation (`0x9671`), `0x1FC`, and indirectly `+0x44` (`0x3F9D`); stages 9, 11 (incl. hole), 23, 28, 32 remained stock-identical and were NOT live-perturbed. |
| **E2** | **ACCEPTED** | Separated container vs APP-slice vs VA end-exclusive byte ranges; corrected count to 2 functional APP bytes + 1 stage-29 table LSB = 3 APP bytes (260 B total container diff); credited T-469 unsigned + T-482 splice; distinguished in-place `.text` edit (`V3`) from `.text` code caves. |
| **E3** | **ACCEPTED** | Dropped Claim 4 from F128 completely (kept only a 1-sentence host-gate footnote clarifying `sidc-write.py:101` sends `0x1014 []`, not ISO 15740 `0x1003`, and `T-495` allowlists `0x2001`/`0x200a`). |
| **E4** | **ACCEPTED** | Reworded to `"does not exit on user SIGTERM (internal handler disposition not isolated)"`, `"achieved zero Errno 13 (EACCES) across two consecutive live sittings (4/4 live opens)"`, documented T-493 `-KILL` on both daemons + `default_killall_fn` nonzero-rc discard, disclosed uncommitted `log show` provenance + camera-OFF quit scope, and carried T-497 Q1 `icdd` live ownership `UNKNOWN` + `dev.reset()` race `PROVISIONAL`. |
| **N1–N5** | **ACCEPTED (all 5)** | Incorporated all 5 precision notes directly into F127 (`N1`–`N3`) and F128 (`N4`–`N5`). |

---

## 3. Cross-Task Consistency Check (Clean after `E1`–`E4`)

Checked against `Finding F119` (`XHF-608`), `Finding F122` (`XHF-647`), `Finding F124` (`XHF-725`), `Finding F125` (`XHF-726`), `Finding F126` (`XHF-727`), `Failure X126` (`XHF-710`), `Failure X127` (`XHF-717`), `Failure X128` (`XHF-741`), `Failure X129` (`XHF-746`), `Failure X130` (`XHF-749`), `Failure X131` (`XHF-752`), `T-480` (`XHF-732`), `T-483` (`XHF-735`), `T-497` (`XHF-753`), `T-498` (`XHF-754`), and `T-500` (`XHF-756`). With `E1`–`E4` applied, **zero contradictions remain**.

---

## 4. Final Promoted Finding Texts (for Linear)

### `Finding F127`
- **Title:** `Finding F127: closed-camera modified-firmware round trip live-proven — T-469/T-482 V1+V3 signed image (579872bb…) installed via RAM key-swap, cold-booted natively from NAND, proved V3 (cmp r3,#0 @ 0x40486228) on LCD, and reverted to genuine stock 2.00 via menu with stock OlderVer restored (LIVE, n=1, scoped)`
- **Labels:** `finding`, `CONFIRMED`, `modification` (Project `P-XHF-4`).
- **Summary of claims & boundaries:** All `E1`, `E2`, `N1`–`N3` edits applied verbatim (see Linear issue description created from this finalized record).

### `Finding F128`
- **Title:** `Finding F128: macOS host PTP USB exclusivity — /usr/libexec/ptpcamerad does not exit on user SIGTERM and Preview.app was the sole observed Mach-IPC respawn trigger (15/15 logged activations); quitting Image Capture/Photos/Preview (Cmd+Q) + T-493 full-lifetime SIGKILL suppression achieved zero Errno 13 (EACCES) across two consecutive live sittings (HOST/LIVE, scoped)`
- **Labels:** `finding`, `CONFIRMED`, `modification` (Project `P-XHF-4`).
- **Summary of claims & boundaries:** All `E3`, `E4`, `N4`–`N5` edits applied verbatim (Claim 4 dropped; see Linear issue description created from this finalized record).
