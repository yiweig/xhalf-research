# Plan-Critic Review: T-510 Stage-1 Single-Shot `.RAW`+`.JPG` Live Session Plan & Host Tooling (T-511 / Linear XHF-769)

- **Reviewer role:** Fresh-context `plan-critic` (pure offline, read-only review; zero camera/USB/SD-card/Volumes/Linear/git-write actions)
- **Date:** 2027-01-01
- **Verdict:** **`EDITS REQUIRED`** (6 blocking findings `E1`–`E6`; 7 non-blocking findings/recommendations `N1`–`N7`)
- **Authorization status:** **HOLD STANDS** — do not freeze plan, copy to SD card, or request owner Tier-3 go until all blocking findings `E1`–`E6` are fixed and re-checked on the final commit.

---

## 0. Reviewed Artifacts & Exact Observed SHA-256 Pins

| Artifact | Path | Observed Size (B) | Observed SHA-256 |
|---|---|---:|---|
| Plan under review | `research/plans/2027-01-01-t510-raw-stage1-session-plan.md` | — | `cffaaa9a89057446c4cb0bb95045c0bbf23fe262f0edf82b28392683683c3484` |
| T-510 host preflight | `scripts/patches/t510_session_preflight.py` | 19,484 | `238f536d8a98d5881fcabd70cd82236b51844b84620e277fa333da945b812e4e` |
| T-510 card prep | `scripts/images/t510_card_prep.py` | 15,528 | `ed7d194a19575e4e89d5e2742b246deeec4183a0c91fc988e85aad7ddc846d49` |
| T-510 card prep tests | `tests/t510_card_prep_test.py` | — | `2f358af2ec7a9db28c9eb0a7f6892e463d5a9d6c7577060d78ccfb21efaab7bc` |

Cross-checked directly against disk:
- `scripts/patches/t489_ptp_smoke.py`, `scripts/patches/t489_usb_exclusivity_guard.py`, `scripts/patches/t443_live_wrapper.py`, `scripts/patches/t443_session_driver.py`, `tools/h12/sidc-write.py`, `scripts/firmware-format/raw12_to_dng.py`, `.gitignore`
- `research/validation/T-508-raw-stage1-flash-readiness.md`, `research/validation/T-509-raw-stage1-signed-addendum.md`, `research/validation/T-505.md`
- `research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md`, `research/sessions/2027-01-01-t499-rev21-sitting-closeout.md`, `docs/macos-usb-exclusivity-checklist.md`

**Hash & numeric pin check result:** Every single one of the `24` files in `t510_session_preflight.py` (`PINS`) plus `t510_session_preflight.py` and `t510_card_prep.py` (`26` files total), all `9` SHAs in Plan §8, file size `165,795,434` B, diff counts (`282` B across `10` runs), checksums (`0x1FC = 0xFABA6EDA`, 6 stage words `[0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x91E9, 0xB757]`, NAND header `+0x42 = 0x3896` and `+0x44 = 0x3B15`), and pass counts (`29 PASS` host pins, `10 PASS` candidate card, `9 PASS` stock card, `34 PASS` offline card-prep tests) **match disk and T-508/T-509/flash_gate verbatim**.

---

## 1. Blocking Findings (`E1`–`E6`) — Must Fix Before Plan Freeze / Owner Go

### `E1` — `build/captures/t510-stage1/` is NOT git-ignored (contradicts Plan §5 A10 and risks committing raw/image bytes)
- **Where:** Plan §5 A10 (lines 118–125) states: *"copy the new `.RAW` + `.JPG` pair(s) into git-ignored `build/captures/t510-stage1/` (never commit raw/image bytes to git)."*
- **Observed evidence:** `.gitignore` lines 34–35 ignore **only** `/build/images/` and `/build/payloads/`. Running:
  ```sh
  git check-ignore -v build/captures/t510-stage1/DSCF0001.RAW build/captures/t510-stage1/DSCF0001.JPG build/captures/t510-stage1/DSCF0001.dng build/images/x.dat build/payloads/x.bin
  ```
  matched **only** `build/images/x.dat` and `build/payloads/x.bin` — all three `build/captures/t510-stage1/*` paths are **NOT ignored**.
- **Risk:** Copying ~18 MB `.RAW` frames, `.JPG` pairs, and ~24 MB `.dng` outputs into `build/captures/t510-stage1/` creates untracked binary files directly in the git working tree, risking accidental staging/commit in violation of `AGENTS.md` ("**Bytes stay out of git.**").
- **Required fix:** Add `/build/captures/` to `.gitignore` and verify via `git check-ignore -v` before plan freeze (or relocate A10 captures to a genuinely ignored path).

### `E2` — §9 Conditional UART0 `SPBoot>` fallback has a one-card deadlock / wrong-image hazard and omits the power-OFF TX-wiring transition and `R-BOOT-UNCLASSIFIED`
- **Where:** Plan §7 & §9 (lines 157–161).
- **Defects:**
  1. **One-card deadlock / re-flashing broken candidate:** §9 Step 3 says: *"`j 0x40000200` once → on Fujifilm UI, lift all probes away first and run Phase B stock menu revert immediately without powering off."* On a post-A8 boot failure, **Card A still carries the Stage-1 candidate `FPUPDATE.DAT` (`239519df…`)**, NOT stock! You cannot swap Card A while powered ON, powering OFF loses the `w l` RAM fix, and running Firmware Update with Card A unchanged would re-flash the failing candidate.
  2. **Missing power-OFF transition & TX wiring pinout between listen-only Step 1 and interactive Step 2/3:** Step 1 keeps `BP TX disconnected`; Step 2 immediately runs interactive `r h` / `w l` / `j` without specifying: **power camera OFF first**, stage verified stock `FPUPDATE.DAT` (`3c1c6629…`) onto Card A via `t510_card_prep.py --mode reload-stock --eject` and reinsert into still-OFF camera, connect `BP TX (IO4) -> 1k -> C2/C3-P2 (RX)` (GND first, rear LCD/top-plate flexes + battery secured), power ON once more into `SPBoot>`, re-verify `<computed> == 8e05` banner, and check all pre-check readbacks (`r l 0x40000b94 4`, `0x40000b98..ba8`, `0x400006c4`, `r h 0x3f000042 2 == 3896`, `r h 0x3f000044 2 == 3b15`).
  3. **Missing `R-BOOT-UNCLASSIFIED` & explicit `R-NEITHER` boundary on stage-29 mismatch:** Add `R-BOOT-UNCLASSIFIED` (post-install boot fails after 1 power cycle and owner declines UART -> STOP, no repeated power cycles, no `.brn`, never guess class from black LCD alone) and explicitly note in §9 Step 2 that `<computed> != 8e05`, `+0x44 != 3b15`, or any `stg%d chksum err` (specifically including Stage-29 mismatch `stg29 chksum err` -> `0x4000F290: b .`) / `final chksum err` (`0x4000F35C: b .`) is `R-NEITHER` (no `w`/`j`).

### `E3` — S0 & A3 shell blocks and §7 stop table drop `NO set -e` hygiene, repo-relative log path rules, A3 `pgrep` logging, and proven S0/A3 exit partitions
- **Where:** Plan §4 (lines 68–92), §5.3 (lines 99–106), §7 (lines 147–155).
- **Defects vs actual scripts on disk & `docs/macos-usb-exclusivity-checklist.md`:**
  1. **No `NO set -e` rule:** `docs/macos-usb-exclusivity-checklist.md` §3 mandates *"lead never runs with `set -e`; always records exit code, runs gate checker and appends `OPERATOR POST-RUN ...` lines"*. Neither §4.2 nor §5.3 states `set +e` / never run with `set -e`; under `set -e`, a nonzero `t489_ptp_smoke.py` or `t489_usb_exclusivity_guard.py` exit aborts the shell before `SMOKE_RC=$?` / `S0-GATE` / `OPERATOR POST-RUN` append runs.
  2. **Missing repo-relative path rule & variable declarations:** Both `t489_ptp_smoke.py:_resolve_inside_logs()` (line 67) and `t489_usb_exclusivity_guard.py:_resolve_inside_logs()` (line 164) **refuse (`rc=2`) absolute paths** and require repo-relative paths inside `research/sessions/logs/`. Plan §4.2/§5.3 reference `$LOGS0`, `$CONS0`, `$LOGA3`, `$CONA3`, `$GA3` without showing assignments or stating the repo-relative requirement (and omit `echo` of `SMOKE_RC`/`GATE_RC`/`GRC`).
  3. **Incomplete S0 exit partition in §7:** Plan §7 only has `R-SMOKE-LINK` ("S0 fails before `OpenSession OK`") and `R-SMOKE-DETACH`. It drops four distinct outcomes produced by `t489_ptp_smoke.py` + the 4-clause gate:
     - **`R-SMOKE-PIN` (`SMOKE_RC=2`):** pin/AST/path failure before suppressor/USB -> STOP (must NOT be misread as a retryable non-`Errno 13` `R-SMOKE-LINK`!).
     - **`R-SMOKE-PRELINK` (`SMOKE_RC=1`, `GATE_RC=1`, `SMOKE PRE-LINK REFUSAL:` with no `reconnect:` / `OpenSession OK` / `SMOKE FAIL`):** zero USB touched; allows at most 1 retry (counting toward the global 2-run S0 cap) using **fresh non-existing** `$LOGS0`/`$CONS0` (never overwriting run 1).
     - **`R-SMOKE-GUARD` (any failure AFTER `OpenSession OK`, e.g. `BRN GUARD: REFUSING` or mid-sweep timeout/error):** session WAS opened -> **NO retry tonight**, unplug after process exits, power OFF, STOP.
     - **`R-SMOKE-POSTCHECK` (`SMOKE_RC=0` with `GATE_RC=1`, e.g. `CloseSession -> 0x2002` or `SMOKE NOTE`):** **NO retry tonight**, unplug, power OFF, STOP.
  4. **Incomplete A3 guard/checklist gates:** Missing `docs/macos-usb-exclusivity-checklist.md` §4 requirement to record the 3 empty GUI `pgrep` checks **plus informational `pgrep -x ptpcamerad` status** in `$LOGA3` before A3 launch; missing `$GA3` `suppressor: killall error` count audit; and missing §7 rows for **`R-GRD2`** (guard pre-spawn `rc=2` with no child `THE INVOCATION` line — zero bytes sent), **`R-GRD-HOSTDEATH`** (guard killed externally while child `start_new_session=True` may still run), and **`BRN GUARD: REFUSING`** card-remediation rule (never touch card while ON; power OFF cleanly, run host full-filesystem preflight before any future plan).

### `E4` — Proven pre-flash, mid-burn, and Phase B safety rules dropped from Rev 2.1
- **Where:** Plan §5 (lines 97–113), §6 (lines 136–142), §7 (lines 147–155).
- **Defects:**
  1. **`R-MID` (mid-burn stall rule) missing:** No pre-declared threshold/action if the ~5-min burn in A7 or B4 stalls (Rev 2.1 rule: never power off merely because slow; at 15 min continuous no-progress or explicit updater error screen, photograph screen + elapsed time, STOP and consult lead; any H13 `.brn` is a NEW explicit owner emergency go).
  2. **Pre-flash & Phase B/C1 screen-mismatch rules missing:**
     - **`R-PRIME-BAD` (A1→A2):** if A1 unexpectedly reaches `2.00 -> 2.00` confirm BEFORE key-swap -> press `CANCEL` once at `eStage=2` (write-free abort), power OFF, STOP (do not plug USB or press `OK`).
     - **`R-A5-RSA` / `R-A5-VER` (A5):** post-key-swap refusal (`FIRMWARE FILE IS CORRUPTED` or `Latest firmware already installed`) -> non-destructive pre-flash refusal, power OFF per screen, STOP (no retry loop).
     - **Phase B `B2` refusal handling:** missing pre-declared action if B2 gets `OlderVer` (V3 not active -> power OFF, STOP, do not reflash another mod) or `FIRMWARE FILE IS CORRUPTED` (power cycle once, re-verify Card A on host with `--expect stock` `9 PASS`, at most 1 retry; never run key-swap on candidate).
     - **C1 unexpected confirm:** if stock C1 reaches `2.00 -> 2.00` instead of `OlderVer` -> press **`CANCEL` once at `eStage=2`** (write-free abort) and report; do NOT press `OK`.
  3. **`eStage=1` Cancel/Return hazard omitted:** Must state that `CANCEL`/`Return` at `eStage=1` writes `B:\USER_RES` (not write-free, T-431 §4.4), whereas `CANCEL` at expected `eStage=2`/`eStage=3` is write-free.
  4. **`R-IDLE-PREOFF` vs `R-B4-PREOFF` conflated in §7:** At `R-IDLE-PREOFF` (Phase A pre-A7), NAND still holds **genuine stock `2.00`**; at `R-B4-PREOFF` (Phase B pre-B4), NAND still holds **Stage-1 candidate** (NOT stock; requires a fresh go for later revert, and any check-boot failure enters §9.0). Separate these two rows explicitly.

### `E5` — `R-SHOT-HANG` recovery omits battery-pull escalation, Card A FAT32 corruption check before Phase B, and non-hang capture failure cases
- **Where:** Plan §1 item 2 (line 16), §5 A9 (lines 114–116), §7 `R-SHOT-HANG` (line 154).
- **Defects:**
  1. **Unresponsive power switch + dirty FAT32 risk mid-`vfsWrite`:** If Shot 1 hangs or hits `DEAD>` while `ViewCB_RawData` is writing ~18 MB synchronously to Card A, the power switch may be unresponsive AND cutting power mid-write can leave Card A's FAT32 filesystem dirty/corrupted.
  2. **Required clarification for `R-SHOT-HANG`:** Specify exact recovery order:
     - Power OFF cleanly via power switch (**battery pull ONLY if power switch is unresponsive**; wait ~10 s).
     - With camera **OFF**, remove Card A, mount on Mac reader, check FAT32 health / copy any partial `.RAW`/`.JPG` off card to `build/captures/t510-stage1/`, and run `t510_card_prep.py --mode reload-stock --vol /Volumes/<CARD> --camera-off-confirmed --eject`. If Card A fails to mount cleanly or `t510_card_prep.py` refuses (`rc != 0`), **STOP — do NOT insert a damaged/unverified card into the camera**; resolve on host first.
     - Reinsert verified stock Card A while **OFF**, power ON once **without** pressing shutter to confirm clean boot into normal UI (if that 1 cold boot fails to reach UI, do NOT cycle power again -> enter §9 / `R-BOOT-UNCLASSIFIED`), then proceed directly with Phase B stock menu revert via `V3`.
  3. **Non-hang Shot 1/2 outcomes:** Explicitly state that if Shot 1/2 saves `.JPG` cleanly with `0` `.RAW` files (falsifying the `PROVISIONAL` CDSP `sp5kModeSet(0x13)` direct-YUV bypass assumption), record the observation and still proceed normally to Phase B stock revert.

### `E6` — A9 Shot 2 "dark/covered frame" risks tripping `>= 1.0 s` AE (leaving the validated `< 1.0 s` path) AND A10 `raw12_to_dng.py` CLI has a 16-bit/`--shift4` and multi-candidate `(W, H)` trap
- **Where:** Plan §5 A9 (line 115) & A10 (lines 121–125).
- **Defects:**
  1. **A9 Shot 2 dark/covered frame AE trap:** Covering the lens in Auto/Program mode pushes auto-exposure to **`>= 1.0 s`** (or fires flash), exiting the T-503/T-505 validated `< 1.0 s` single-shot envelope (`nShutSec == 0`, Long Exposure NR / `View_RawDPCProcess` path). Require Shot 2 to either use a **fixed manual shutter speed `< 1.0 s` (e.g., `1/60 s`, flash OFF)** for a covered dark frame, or shoot a second well-lit `< 1.0 s` scene.
  2. **A10 `raw12_to_dng.py` multi-candidate & bitmode-4 (`16-bit`) trap:** Verified directly in `scripts/firmware-format/raw12_to_dng.py`:
     - `inspect --auto` defaults to `--bits 12` and picks rank-1 (`W%32==0`, `abs(ar - 4/3)`, largest `W` first — so for `18,000,000` B it selects landscape `4000x3000` over portrait `3000x4000`, and for a `24,000,000` B bitmode-4 16-bit `*_16b.RAW` file — divisible by 3! — `--bits 12` silently mis-factors it as 16 MP 12-bit!).
     - Passing `--shift4` with `--bits 16` raises `ValueError("--shift4 is only valid with --bits 12")` (line 241).
     - `convert` defaults `--cfa` to `RGGB`, whereas X-HF1 CFA phase is `UNKNOWN` until inspected on real frames.
  3. **Required fix in A10:** (a) Check filename & byte size first (`*_16b.RAW` or `2*W*H` -> use `--bits 16` and omit `--shift4`; 12-bit -> `--bits 12` with `--shift4`); (b) run `inspect` to review the full ranked `(W, H)` list (checking portrait `3:4` vs landscape `4:3` and OB borders) before running `inspect --width <W> --height <H>` and `convert --width <W> --height <H> --cfa <CFA>`; and (c) state explicitly that **Phase B stock revert proceeds in the same sitting regardless of offline DNG parameter tuning** (do not delay Phase B while iterating on CFA/OB/geometry offline).

---

## 2. Non-Blocking Findings & Recommendations (`N1`–`N7`)

- **`N1` — Cite T-509 Phase-2 signed addendum & complete §1/§2 provenance details:**
  - Plan §1 line 12 lists `T-505, T-506, T-507, T-508, or T-510` and omits **`T-509`** (`research/validation/T-509-raw-stage1-signed-addendum.md`, `77 PASS, 0 FAIL` on the exact signed image hash). Add `T-509` to §1 and §2.
  - Add T-508/T-509's remaining unmodeled items to §1 for complete parity: CodeSentry / unmapped runtime integrity checks beyond the 6-stage table, mid-burn power loss, and burst/continuous/movie/2-in-1/long-exposure shooting interactions.
  - Note accurate live `n` counts in §1 item 6: `Preview.app` `Cmd+Q` + `-KILL` guard achieved zero `EACCES` twice (`n=2`: T-498 and T-499/T-500), and RAM key-swap detach-to-confirm succeeded `n=3` (full install `n=2`: Sitting-2 and T-499/T-500).
  - Fill in byte sizes for `t510_session_preflight.py` (`19,484` B) and `t510_card_prep.py` (`15,528` B) and full paths for `firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem` and `research/captures/l1-map-complete.json` in §2.
- **`N2` — `pgrep` multi-pattern clarity:**
  - Verified directly from `/usr/bin/pgrep` arm64 disassembly (`0x1000010f8`/`0x100001188`) that macOS `pgrep` ORs multiple `pattern ...` operands, so `pgrep -x 'Image Capture' Photos Preview ptpcamerad` is syntactically valid. However, passing `-l` (or running the 4 separate `pgrep -x` checks per `docs/macos-usb-exclusivity-checklist.md`) immediately identifies *which* process matched and cleanly separates the 3 fail-closed GUI checks from the informational `ptpcamerad` log line at A3. Also include pre-A3 SHA re-check of guard + wrapper.
- **`N3` — Card A `.RAW` preservation verified in code; add explicit regression test & card-prep fail-closed note:**
  - Audited `t510_session_preflight.py:check_card()` lines 173–270: `.RAW` files inside `DCIM/100_FUJI` do not match `*.brn`, `firmware*`, `fpupdate*`, or `ROOT_FORBIDDEN_NAMES`, so `--expect stock` cleanly allows `.RAW` files without false-failing. Likewise `t510_card_prep.py --mode load-candidate` cleanly handles both stock-present and no-`FPUPDATE.DAT` cards (tests 1–2 PASS).
  - Recommend adding a test in `tests/t510_card_prep_test.py` placing `DCIM/100_FUJI/DSCF0027.RAW` + `DSCF0027.JPG` + `FW_TEMP.DAT` on the fixture before `reload-stock` to prove `.RAW` files survive untouched and pass `--expect stock` (`9 PASS, 0 FAIL`).
  - Explicitly state in Plan §3.3 & §6 B0: on any `t510_card_prep.py` nonzero exit or `EJECT FAIL`, **do NOT insert Card A into the camera** until resolved on host.
- **`N4` — Minor defensive polish in `t510_session_preflight.py` and `t510_card_prep.py` (no safety bugs found):**
  - `t510_session_preflight.py` lines 419–423: `argv.index("--expect")` raises `ValueError` (uncaught, exit 1) instead of `IndexError` (usage exit 2) if `--card` is passed without `--expect` — change to `except (IndexError, ValueError):`.
  - `t510_card_prep.py`: (a) `reload-stock` currently relies on post-copy preflight (`rc=4`, before eject) rather than running the pre-delete `*.brn`/`firmware*`/nested-`FPUPDATE*` walk before unlinking `FPUPDATE.DAT` (safe as-is since eject never runs, cleaner if checked pre-delete); (b) `clean-candidate` does not `fsync` the volume dir fd after unlinking (mitigated by `diskutil eject`); (c) checking `.is_file()` on `CAND_SRC`/`STOCK_SRC` before `sha256_file()` converts missing source `FileNotFoundError` into clean `REFUSE (rc=3)`. (If either script is touched, update `PREFLIGHT_SHA` if needed, re-run tests, and refresh §2/§3/§8 SHAs.)
- **`N5` — Canonical log header contract & explicit Python interpreter note:**
  - Explicitly document the interpreter distinction (`.venv/bin/python3` `3.12.12` for offline scripts; `/usr/local/bin/python3` `3.14.6` for live USB smoke/guard/wrapper matching `WRAPPER_ARGV0`), require `/usr/local/bin/python3 --version` in the canonical log header, and list required log-header fields (`=== end header ===`, frozen plan commit/SHA, verbatim go + attestation, `29 PASS`, `flash_gate` outputs, `load-candidate` output).
- **`N6` — S0.1 card-error rule & A2→A6 zero-touch reminder:**
  - Carry forward Rev 2.1's brief S0.1 rule (if normal boot shows a card error, power OFF without formatting, reseat once while OFF; second error -> STOP) and explicitly state in A2: press no buttons at refusal screen and never power off or open card door between A2 and A6.
- **`N7` — §8 Go template completeness:**
  - Explicitly include authorization for `C1` stock negative control and conditional §9 UART0 listen-only (plus interactive `SPBoot>` only if all §9 preconditions hold) inside the §8 Go template, and note that `YYYY-MM-DD` must be replaced with the actual sitting calendar date.

---

## 3. Exact Offline Checks Executed & Observed Outputs

1. **`.gitignore` check on `build/captures/t510-stage1/`:**
   ```text
   $ git check-ignore -v build/captures/t510-stage1/DSCF0001.RAW build/captures/t510-stage1/DSCF0001.JPG build/captures/t510-stage1/DSCF0001.dng build/images/x.dat build/payloads/x.bin
   .gitignore:34:/build/images/	build/images/x.dat
   .gitignore:35:/build/payloads/	build/payloads/x.bin
   rc=0
   ```
   *(Confirms `build/captures/` is NOT ignored — `E1`.)*

2. **Host preflight default mode & `--self-test`:**
   ```text
   $ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py
   ... (24 file pins + 5 AST/length checks PASS) ...
   SUMMARY: 29 PASS, 0 FAIL   (exit 0)

   $ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py --self-test
   ... (24 self-test checks PASS) ...
   SELF-TEST SUMMARY: PASS (0 failures)   (exit 0)
   ```

3. **Card-prep offline test suite:**
   ```text
   $ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t510_card_prep_test.py
   ... (PASS 001..034) ...
   SUMMARY: 34 PASS, 0 FAIL   (exit 0)
   ```

4. **Mandatory `flash_gate.py` floor on both images:**
   ```text
   $ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/flash_gate.py build/images/t506-raw-stage1-signed.dat
   image  build/images/t506-raw-stage1-signed.dat
   sha256 239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0
   ... all 10 PASS (stage 9=0x8e05, stage 29=0x91e9; +0x42=0x3896, +0x44=0x3b15) ...
   VERDICT: PASS   (EXIT_SIGNED=0)

   $ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/flash_gate.py firmware/original/2.00/FPUPDATE.DAT
   image  firmware/original/2.00/FPUPDATE.DAT
   sha256 3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
   ... all 10 PASS (stage 9=0x8e05, stage 29=0x9677; +0x42=0x3828, +0x44=0x3fa3) ...
   VERDICT: PASS   (EXIT_STOCK=0)
   ```

5. **Python interpreter & `shasum -a 256` verification:**
   ```text
   /usr/local/bin/python3 --version  -> Python 3.14.6
   .venv/bin/python3 --version       -> Python 3.12.12
   238f536d8a98d5881fcabd70cd82236b51844b84620e277fa333da945b812e4e  scripts/patches/t510_session_preflight.py
   ed7d194a19575e4e89d5e2742b246deeec4183a0c91fc988e85aad7ddc846d49  scripts/images/t510_card_prep.py
   2f358af2ec7a9db28c9eb0a7f6892e463d5a9d6c7577060d78ccfb21efaab7bc  tests/t510_card_prep_test.py
   cffaaa9a89057446c4cb0bb95045c0bbf23fe262f0edf82b28392683683c3484  research/plans/2027-01-01-t510-raw-stage1-session-plan.md
   ```
