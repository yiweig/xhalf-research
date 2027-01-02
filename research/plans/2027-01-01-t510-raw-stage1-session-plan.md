# Stage-1 Single-Shot `.RAW`+`.JPG` Live Sitting Session Plan (T-510 / Linear XHF-768)

**Status:** **FROZEN CANDIDATE FOR CRITIC CONVERSION & TIER-3 OWNER GO (HOLD ACTIVE).** No camera, USB, SD-card, `/Volumes`, or flash action is authorized until `plan-critic` returns `CONVERTED READY` (`E = 0`) on this exact frozen commit and the owner issues a single explicit Tier-3 go + day-of attestation naming that exact commit and every pinned hash in **§8**. All prior goes (`de7452b`, `ffc70c8`, `2d01372`, `daf059c`) are **CLOSED**.

**Goal:** Install signed Stage-1 firmware (`build/images/t506-raw-stage1-signed.dat`, which adds `V1` + `V3` + 5-word Stage-29 in-place Mode-2 `.RAW` writer hooks), capture **2 single-shot `< 1.0 s` `.RAW`+`.JPG` pairs** on Card A, inspect/convert the `.RAW` captures offline via `raw12_to_dng.py`, and revert cleanly via the camera's own menu to genuine stock `2.00` (+ `C1` stock `OlderVer` negative control) in the same sitting.

---

## 1. What was NOT emulated or tested (read first)

Per the post-Sitting-2 no-false-confidence rule (owner, 2026-12-30), the following were **NOT** executed on hardware or emulated end-to-end by `T-505`, `T-506`, `T-507`, `T-508`, `T-509`, or `T-510`:

1. **NAND flash engine, mid-burn power loss & header write (`+0x42 = 0x3896`, `+0x44 = 0x3B15`):** The stock FW1 updater's NAND page/erase/write behavior, bad-block/wear handling, power management or mid-burn power loss during the ~5 min burn, and on-silicon write of `checksum1 = 0x3896` (`+0x42`) and `checksum2 = 0x3B15` (`+0x44`) by op-3 handler `0x400C808C` were not executed on hardware (`T-508`, `T-509`, `T-485`).
2. **Unrecovered `"NEITHER"` boot-hang, CodeSentry & post-load `DEAD>` crash risks (H13 excluded):**
   - Stage-9 entry sum (`0x8E05` at `0x40000B94`) is unchanged from stock, so a valid install passes Stage 9 and **never** enters `SPBoot>`.
   - If a Stage 11/23/28/29/32 `thrMboot` sum (`stg%d chksum err` -> `0x4000F290: b .`) or final `+0x44 == 0x3B15` check (`final chksum err` -> `0x4000F35C: b .`) fails, **NEITHER power cycle, NOR `SPBoot>`, NOR H13 `.brn` recovers it** (`0x100040B4..B8 == 0` disables cold-boot button bypass; standing `.brn` ban applies).
   - CodeSentry (`Finding F119`) and any unmapped runtime integrity checks beyond the 6-stage table were not executed on silicon for this 5-word Stage-29 patch.
   - A post-load `DEAD>` crash or APP hang before UI is **not** covered by H13; if Shot 1 triggers `DEAD>`/`R-SHOT-HANG`, power-cycling into UI without taking a photo enables Phase B stock revert via `V3` (subject to Card A FAT32 verification in `R-SHOT-HANG`).
3. **Live CDSP `sp5kModeSet(0x13)` direct-YUV hardware bypass absence (`PROVISIONAL`, `T-505`):** Static FSM analysis confirms `0x0185 -> 0x0285 -> 0x40193FF8 -> ViewCB_RawData` on single-shot `< 1.0 s`, but hardware CDSP/ISP mode-table dispatch was not executed on silicon. Burst/continuous, movie, 2-in-1/diptych, Film Camera, and `>= 1.0 s` long-exposure shooting modes were **not** modeled or validated and are **out of scope** for this sitting.
4. **Synchronous ~18 MB VFS SD write latency, cache coherency & watchdog:** `vfsOpen`/`vfsWrite`/`vfsClose`, D-cache coherency around `raw_buf` (`0x401408E8`), shutter lag, and ThreadX watchdog behavior while `ViewCB_RawData` writes ~18 MB synchronously were stubbed in Unicorn.
5. **DCF runtime pairing & real `.RAW` pixel geometry:** `0x40534998` (`wFileNum + 1`) vs `store_action.c` (`nextFileKey`), deletion gaps, and `9999` rollover were traced statically (`T-505 §3`), not run on ThreadX/FATFS (`DCIM/100_FUJI` must be pre-populated with `>= 1 .JPG` to avoid the empty-card `0x401CDA00` quirk). `raw12_to_dng.py` (`T-507`/`T-508`) was verified only on synthetic and emulated frames — actual X-HF1 `.RAW` dimensions, bitmode (`12`-bit vs `16`-bit), active area, OB borders, CFA phase, black/white levels, pre/post-WB state, and `ColorMatrix1` await real captures.
6. **Key-swap persistence & macOS USB exclusivity:** RAM key-swap detach-to-confirm succeeded `n=3` (full install `n=2`: Sitting-2 & `T-500`). `Preview.app` `Cmd+Q` + `-KILL` guard achieved zero `EACCES` across two consecutive sittings (`n=2`: `T-498` and `T-500`; `4/4` live opens); `pgrep` is point-in-time (not a lock) and `default_killall_fn` discards `killall` exit status (`T-493`).
7. **Idle drawer timeout & one-card stock reload:** `T-498` hit one idle auto power-off on `PowerMsgDrawer`; exact idle timer duration is unmeasured. `t510_card_prep.py` uses `T-501`'s metadata-free `open('rb')->open('xb')` copy (`35` offline PASS, never yet run on a real mounted SD card).
8. **Conditional UART0 §9 assumptions:** `IRQ` safety at `SPBoot>` is `INCONCLUSIVE` (`T-465`), and Dec-30 `C2/C3` pad wiring has not been re-verified since reassembly.

---

## 2. Exact Pinned Hashes, Interpreters & Artifacts Table

- **Python interpreter split (mandatory):**
  - Offline tools (`t510_session_preflight.py`, `t510_card_prep.py`, `flash_gate.py`, `raw12_to_dng.py`): `.venv/bin/python3` (`Python 3.12.12`), always with `PYTHONDONTWRITEBYTECODE=1` and `-B`.
  - Live USB tools (`t489_ptp_smoke.py`, `t489_usb_exclusivity_guard.py`, `t443_live_wrapper.py`): `/usr/local/bin/python3` (`Python 3.14.6` with `pyusb`/`libusb1`, matching `WRAPPER_ARGV0`). Record `/usr/local/bin/python3 --version` in every canonical session log header.
- **Validation lineage:** Phase-1 unsigned flash-readiness `T-508` (`76 PASS, 0 FAIL`, `a2bf140`), Phase-2 signed-image addendum `T-509` (`77 PASS, 0 FAIL`, `tests/t509-verify-signed.py`), `T-510` card-prep/preflight suite (`35 PASS, 0 FAIL`, `tests/t510_card_prep_test.py`).
- All `24` files below are verified read-only by `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py` (`29 PASS, 0 FAIL`), plus `t510_session_preflight.py` and `t510_card_prep.py` themselves (`26` pinned files total):

| Role | Path | Size (B) | Full SHA-256 |
|---|---|---:|---|
| **Signed Stage-1 candidate** *(only mod licensed)* | `build/images/t506-raw-stage1-signed.dat` | 165,795,434 | `239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0` |
| Unsigned Stage-1 candidate *(ref only, never flash)* | `build/images/T-469-raw-stage1-t506-candidate.dat` | 165,795,434 | `2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2` |
| **Genuine stock 2.00** *(Phase B revert)* | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| Wrapper *(unchanged T-443)* | `scripts/patches/t443_live_wrapper.py` | 3,932 | `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` |
| Session driver *(unchanged, `SESSION_APPROVED=False`)* | `scripts/patches/t443_session_driver.py` | 28,389 | `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` |
| T-437 delegate driver | `scripts/patches/t437_session_driver.py` | 71,020 | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` |
| USB exclusivity guard *(T-493 `-KILL`)* | `scripts/patches/t489_usb_exclusivity_guard.py` | 14,223 | `1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811` |
| Pre-A0 USB smoke *(T-493 `-KILL`)* | `scripts/patches/t489_ptp_smoke.py` | 18,001 | `a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3` |
| SIDC payload module | `tools/h12/sidc-payload.py` | 244,806 | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| SIDC USB transport | `tools/h12/sidc-write.py` | 13,628 | `136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c` |
| `t443_slice.bin` / `t443_verify.bin` | `build/payloads/t443_slice.bin`, `build/payloads/t443_verify.bin` | 468 / 324 | `03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629` / `7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada` |
| `t422_read_code.bin` / `t424_sweep_code.bin` | `build/payloads/t422_read_code.bin`, `build/payloads/t424_sweep_code.bin` | 320 / 456 | `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` / `468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` |
| `owner_pub.pem` / stock `.bpub.pem` | `owner_pub.pem`, `firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem` | 451 / 451 | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` / `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` |
| `t433_candidate_build.py` / `t433-resigned-stock.dat` | `scripts/patches/t433_candidate_build.py`, `build/images/t433-resigned-stock.dat` | 22,891 / 165,795,434 | `606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd` / `866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92` |
| `l1-map-complete.json` | `research/captures/l1-map-complete.json` | 22,657 | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` |
| `t424_example_{hdr,der,b64}.bin` | `build/payloads/t424_example_{hdr,der,b64}.bin` | 40 / 24 / 32 | `71ebc24a89ee16abf53b12d8a3f694fb3adb488d64a001f599c2e2adcc5d2b12` / `1bdfab9a657d2ef25ff540bef938b0fb78808ee5f95b611df832f4f589d570b8` / `21c53cc2da50ff3fb1421a608026d76b71a286006dde0f28e8a965eadff42bdf` |
| `flash_gate.py` | `scripts/images/flash_gate.py` | 9,558 | `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0` |
| `raw12_to_dng.py` | `scripts/firmware-format/raw12_to_dng.py` | 48,116 | `9909797d8b87d1fd4352f9254c5d96999151379061a07cdcb417622fba061e3f` |
| **T-510 preflight** | `scripts/patches/t510_session_preflight.py` | 19,498 | `f6bb0f19caa1bc25d1efce6fc19cda9c7bf2959364785f04fd46d99e8d3dd82a` |
| **T-510 card prep** | `scripts/images/t510_card_prep.py` | 16,236 | `b89aec9c7cb7e12838b47acf5f5d90628686374b9ff4445c2c631ea7b7821fd7` |

**Signed Stage-1 image delta summary (`T-506`/`T-508`/`T-509`, `flash_gate.py` exit `0` `VERDICT: PASS`):** differs from stock in `282` bytes across `10` contiguous runs (`0x1FC` container correction word `0xFABA6EDA`, `V1` `'6'->'7'` at `0x400009A0`, Stage-29 expected word `0x9677->0x91E9` at `0x40000BA4`, `V3` `cmp r3,#6 -> cmp r3,#0` at `0x40486228`, `RAW-1..RAW-5` in Stage 29 `.text` `[0x4049F1D8..0x4051F608)`, and 256-byte `V` signature `[0x09E1D16A, 0x09E1D26A)`). Zero `.bss` changes, zero code caves, UPD/first-stage/headers unchanged. Stage words `[0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x91E9, 0xB757]`; updater writes `+0x42 = 0x3896`, `+0x44 = 0x3B15`.

---

## 3. Pre-Session Host & Card-A Setup (Camera OFF, USB Unplugged)

1. **Standing macOS USB checklist (`docs/macos-usb-exclusivity-checklist.md`):** Owner quits **Image Capture**, **Photos**, AND **Preview** via `Cmd+Q` (never force-kill Preview). Check each separately before plugging USB (and before A3):
   ```sh
   pgrep -xl 'Image Capture'; pgrep -xl Photos; pgrep -xl Preview; pgrep -xl ptpcamerad
   ```
   (Expected before S0/A2: all 4 return `rc=1` with no output. Never manually waive `icdd`; T-493's `-KILL` suppressor manages `icdd`/`ptpcamerad` inside guard/smoke.)
2. **Host preflight & `flash_gate.py` floor:**
   ```sh
   /usr/local/bin/python3 --version
   shasum -a 256 scripts/patches/t510_session_preflight.py scripts/images/t510_card_prep.py
   PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py
   PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/flash_gate.py build/images/t506-raw-stage1-signed.dat
   PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/flash_gate.py firmware/original/2.00/FPUPDATE.DAT
   ```
   Require `SUMMARY: 29 PASS, 0 FAIL` (exit `0`), `flash_gate.py` exit `0` `VERDICT: PASS` on both images, and exact SHA match (`f6bb0f19…` and `b89aec9c…`).
3. **Stage Card A on Mac (Camera OFF, USB unplugged):** Owner removes Card A while camera is **OFF**, mounts in Mac reader (close Finder windows), and runs (or explicitly delegates in go):
   ```sh
   PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/t510_card_prep.py \
     --mode load-candidate --vol /Volumes/<CARD> --camera-off-confirmed --eject
   ```
   Require `SUMMARY: 10 PASS, 0 FAIL` (`DCIM/100_FUJI` non-empty `.JPG`, `EnablePTPAP.txt` non-empty, zero `.brn`/`firmware*`/nested `FPUPDATE*`/sidecars, `FPUPDATE.DAT` SHA `239519df…`), `EJECT OK`, and `CARD_PREP PASS`. **On any nonzero exit or `EJECT FAIL`, do NOT insert Card A into the camera** until resolved on host. Once `EJECT OK`, owner reinserts Card A into the **still-OFF** camera.
4. **Canonical log header contract:** Before launching S0 (and A3), create the canonical log atomically (`open(..., "x")`) with: frozen plan commit + file SHA-256, `/usr/local/bin/python3 --version`, verbatim owner go + day-of attestation, `29 PASS` preflight summary, `flash_gate.py` verdicts on signed candidate + stock, `t510_card_prep.py --mode load-candidate` summary, and the `=== end header ===` marker.

---

## 4. S0 Read-Only USB Smoke Test (T-493 + T-495 Gate)

1. **S0.1–S0.3:** Power ON camera normally (battery `>= 80%`). **S0.1 card-error rule:** if normal boot shows a card error, power OFF cleanly without formatting, reseat Card A once while OFF, and power ON again; a second card error -> **STOP**. Assign **repo-relative** paths inside `research/sessions/logs/` (mandatory: `t489_ptp_smoke.py:_resolve_inside_logs()` refuses absolute paths with `rc=2`!):
   ```sh
   TS=$(date +%Y%m%d-%H%M%S)
   LOGS0="research/sessions/logs/t510-s0-smoke-${TS}.log"
   CONS0="research/sessions/logs/t510-s0-console-${TS}.log"
   ```
   Write canonical log header to `$LOGS0` (`$CONS0` must NOT pre-exist). Re-verify all 4 `pgrep -xl` checks (`Image Capture`, `Photos`, `Preview`, `ptpcamerad`) empty, then plug USB (`LCD` shows `USB`).
2. **S0.4 Smoke command (NEVER run with `set -e` — `set +e` mandatory so gate & `OPERATOR POST-RUN` always run; max 2 total S0 invocations under this go; outer 180 s hard kill):**
   ```sh
   set +e
   cd /Users/yiweigao/Code/scratch/xhalf-research
   if [ -e "$CONS0" ]; then echo "REFUSE: console pre-exists"; exit 2; fi
   /usr/local/bin/python3 -B -c '
   import subprocess, sys
   try:
       rc = subprocess.run(sys.argv[1:], timeout=180).returncode
   except subprocess.TimeoutExpired:
       sys.exit(99)
   sys.exit(rc)
   ' /usr/local/bin/python3 -B scripts/patches/t489_ptp_smoke.py --log "$LOGS0" > "$CONS0" 2>&1
   SMOKE_RC=$?
   /usr/local/bin/python3 -B -c '
   import sys
   log_s, con_s = open(sys.argv[1]).read(), open(sys.argv[2]).read()
   checks = [
       ("exact SMOKE PASS line in canonical log", "SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB close clean" in log_s),
       ("BRN GUARD PASS line in canonical log", "BRN GUARD: PASS" in log_s),
       ("CloseSession 0x2001 or 0x200a reply in console stdout capture", "CloseSession -> 0x2001" in con_s or "CloseSession -> 0x200a" in con_s),
       ("no SMOKE NOTE / SMOKE FAIL / CloseSession best-effort failed in console", not any(k in con_s for k in ("SMOKE NOTE", "SMOKE FAIL", "CloseSession best-effort failed"))),
   ]
   lines = ["S0-GATE " + ("PASS " if ok else "FAIL ") + n for n, ok in checks]
   print(chr(10).join(lines))
   open(sys.argv[1], "a").write(chr(10).join(lines) + chr(10))
   sys.exit(0 if all(ok for _, ok in checks) else 1)
   ' "$LOGS0" "$CONS0"
   GATE_RC=$?
   echo "SMOKE_RC=$SMOKE_RC GATE_RC=$GATE_RC"
   /usr/local/bin/python3 -B -c '
   import sys
   open(sys.argv[1], "a").write("OPERATOR POST-RUN smoke_outer_rc=" + sys.argv[2] + " s0_gate_checker_rc=" + sys.argv[3] + chr(10))
   ' "$LOGS0" "$SMOKE_RC" "$GATE_RC"
   ```
   Require `SMOKE_RC=0`, `GATE_RC=0`, all 4 `S0-GATE PASS`, `CloseSession -> 0x2001` or `0x200a`, zero `EACCES`/timeout/`SMOKE NOTE`.
3. **S0.5–S0.6:** Unplug USB → confirm clean detach to normal shooting UI (`R-SMOKE-DETACH` if stuck/frozen) → power OFF via power switch, wait ~10 s.

---

## 5. Phase A — Install Stage-1 Firmware & Capture Single-Shot `.RAW` + `.JPG`

1. **A0 (Pre-condition & Drive Check):** Power ON cold from OFF (USB unplugged, battery `>= 80%`). Verify normal shooting UI, **single-shot drive mode**, **Long Exposure NR = OFF**, **flash = OFF**, **NOT Film Camera mode**, **NOT 2-in-1 / diptych**. Enter `USER SETTING > FIRMWARE UPDATE` (`eStage=1`, `2.00` shown). *(Warning: do NOT press `CANCEL`/Return at `eStage=1` — `eStage=1` cancel writes `B:\USER_RES`, T-431 §4.4; only `CANCEL` at `eStage=2`/`eStage=3` is write-free.)*
2. **A1–A2 (Priming Refusal):** After lead checks all 4 `pgrep -xl` checks empty, press `OK` once at `eStage=1`. Wait ~20 s untouched until stock key refuses with `"FIRMWARE FILE IS CORRUPTED / TURN OFF THE CAMERA"` (`R-PRIME`, proving stock key active + `FW_TEMP.DAT` staged; if A1 unexpectedly reaches confirm -> **`R-PRIME-BAD`**). Press **no buttons** on the refusal screen, and **never power off or open the card door between A2 and A6**. If camera auto-powers-off while cable is out, restart cold from A0 (do not re-run S0). Re-verify all 4 `pgrep -xl` checks empty, then plug USB with refusal showing.
3. **A3 (Key-swap under guard — ONCE per boot; `set +e` mandatory; repo-relative paths inside `research/sessions/logs/`):**
   - Re-verify `shasum -a 256 scripts/patches/t489_usb_exclusivity_guard.py scripts/patches/t443_live_wrapper.py` match pins (`1376573b…` and `93afa3ba…`).
   - Run the 3 fail-closed GUI `pgrep -xl` checks (`Image Capture`, `Photos`, `Preview` — all MUST be empty) plus informational `pgrep -xl ptpcamerad`, and **append all 4 results into `$LOGA3`** before launching the guard (per `docs/macos-usb-exclusivity-checklist.md` §4).
   - Assign **repo-relative** paths (`$LOGA3` pre-created with header + `=== end header ===`; `$CONA3` and `$GA3` must NOT pre-exist):
   ```sh
   set +e
   cd /Users/yiweigao/Code/scratch/xhalf-research
   TS=$(date +%Y%m%d-%H%M%S)
   LOGA3="research/sessions/logs/t510-a3-keyswap-${TS}.log"
   CONA3="research/sessions/logs/t510-a3-console-${TS}.log"
   GA3="research/sessions/logs/t510-a3-guard-${TS}.log"
   # (Create $LOGA3 with header + GUI/ptpcamerad pgrep status BEFORE the guard invocation below.)
   if [ -e "$CONA3" ] || [ -e "$GA3" ]; then echo "REFUSE: output capture pre-exists"; exit 2; fi
   /usr/local/bin/python3 -B scripts/patches/t489_usb_exclusivity_guard.py "$LOGA3" "$CONA3" > "$GA3" 2>&1
   GRC=$?
   echo "GRC=$GRC"
   /usr/local/bin/python3 -B -c 'import sys; open(sys.argv[1],"a").write("OPERATOR POST-RUN guard exit code = " + sys.argv[2] + chr(10))' "$LOGA3" "$GRC"
   grep -c "suppressor: killall error" "$GA3" || true
   ```
   Require: `GRC=0`, exactly one `real_run rc=0 in ...s` line in `$LOGA3`, `session complete: swap legs + re-read + double-read verified` (6 swap rounds `payload_status=1`, all hook restores + `DOUBLEREAD` PASS) in `$CONA3`, and `WRAPPER_RC=0` with zero `GUARD REFUSAL`/`GUARD EXCEPTION`/`GUARD WARNING` and zero `suppressor: killall error` in `$GA3`.
4. **A4 (Detach):** Unplug USB → confirm clean detach to shooting/playback screen (`R-DETACH-BAD` if stuck).
5. **A5–A8 (Stay-at-Camera Flash Sequence):**
   - Navigate `USER SETTING > FIRMWARE UPDATE` → press `OK` once at `eStage=1`. (If refused -> **`R-A5-RSA` / `R-A5-VER`**.)
   - **A6 (`VerMsgDrawer`, `eStage=2`):** Stay continuously at the camera. Verify `2.00 -> 2.00` on sight → press `OK` **once** (no double-press).
   - **A7 (`PowerMsgDrawer`, `eStage=3`):** Verify `PowerMsgDrawer` on sight → press `OK` **once within 10–15 s** (never leave drawer idle, never blind double-press). From this `OK` onward: stay at camera for entire ~5 min burn, never touch/power-off/open doors (`R-MID` if stalled >= 15 min).
   - **A8 (Completion):** Follow on-screen instruction (`turn off the camera` via power switch + wait ~10 s, or auto-reboot).
6. **A9 (Cold Boot & Stage-1 Single-Shot `< 1.0 s` Capture Test):**
   - Power ON cold (USB unplugged) → confirm normal shooting UI & version `2.00`. (If cold boot fails to reach UI after 1 power cycle -> enter **§9 / `R-BOOT-UNCLASSIFIED`**.)
   - Verify **single-shot drive mode**, **flash OFF**, **NR OFF**, **shutter speed `< 1.0 s`** (do NOT shoot in burst, movie, Film Camera, or 2-in-1 mode).
   - Shoot **2 single-shot `< 1.0 s` photos**:
     - **Shot 1:** Well-lit scene with a neutral grey/white object + colored object (shutter `< 1.0 s`).
     - **Shot 2:** Either a second well-lit `< 1.0 s` scene **OR** a covered-lens dark frame taken ONLY with **explicit manual shutter `< 1.0 s` (e.g., `1/60 s`, flash OFF)** — **NEVER** cover the lens in Auto/Program mode (Auto AE pushes shutter `>= 1.0 s` or fires flash, exiting the validated `< 1.0 s` envelope!).
   - Observe shutter/SD-write cadence, confirm UI stays responsive (if hang/`DEAD>` -> **`R-SHOT-HANG`**), and verify in-camera playback shows the new `.JPG`(s) cleanly.
   - Power OFF cleanly via power switch.
7. **A10 (Offline Capture Inspection — Camera OFF):**
   - Remove Card A while camera is **OFF**, mount on Mac reader, copy the new `.RAW` + `.JPG` pair(s) into git-ignored `build/captures/t510-stage1/` (verified ignored by `.gitignore: /build/captures/` — never commit raw/image bytes to git).
   - If Shot 1/2 produced `.JPG` cleanly with `0` `.RAW` files, record that observation honestly (falsifying the `PROVISIONAL` CDSP `sp5kModeSet(0x13)` direct-YUV bypass assumption) and still proceed cleanly to **Phase B** stock revert!
   - If `.RAW` file(s) exist, check exact filename & byte size FIRST (`*_16b.RAW` or `2*W*H` -> `--bits 16` and omit `--shift4`; 12-bit -> `--bits 12` with `--shift4`), then inspect the full ranked `(W, H)` candidate list (checking portrait `3:4` vs landscape `4:3` and OB borders) BEFORE running explicit `convert`:
     ```sh
     ls -la build/captures/t510-stage1/
     PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/firmware-format/raw12_to_dng.py inspect --bits 12 build/captures/t510-stage1/<FILE>.RAW
     PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/firmware-format/raw12_to_dng.py inspect --bits 12 --width <W> --height <H> build/captures/t510-stage1/<FILE>.RAW
     PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/firmware-format/raw12_to_dng.py convert \
       build/captures/t510-stage1/<FILE>.RAW --bits <12|16> --width <W> --height <H> --cfa <RGGB|GRBG|GBRG|BGGR> [--shift4] \
       --exif-from build/captures/t510-stage1/<FILE>.JPG -o build/captures/t510-stage1/<FILE>.dng
     ```
   - **Phase B independence rule:** **Phase B stock revert proceeds in the same sitting immediately after copying captures off Card A** — do NOT delay Phase B while iterating on offline CFA/OB/DNG tuning!

---

## 6. Phase B — Clean Menu Revert to Genuine Stock `2.00` & Negative Control (Same Sitting)

1. **B0 (Host Stock Reload — Camera OFF):** With Card A on Mac reader (USB unplugged), run:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/images/t510_card_prep.py \
     --mode reload-stock --vol /Volumes/<CARD> --camera-off-confirmed --eject
   ```
   Require `SUMMARY: 9 PASS, 0 FAIL` (`FPUPDATE.DAT` SHA `3c1c6629…`, zero `FW_TEMP.DAT`/sidecars; captured `.RAW`/`.JPG` files in `DCIM/100_FUJI` stay untouched), `EJECT OK`, and `CARD_PREP PASS`. **On any nonzero exit or `EJECT FAIL`, do NOT insert Card A into the camera** until resolved on host. Once `EJECT OK`, reseat Card A in still-OFF camera.
2. **B1–B5 (Revert — NO RAM key-swap):**
   - Power ON cold (native stock key in RAM; `V3` accepts stock `rev=6`).
   - Enter `USER SETTING > FIRMWARE UPDATE` → press `OK` once at `eStage=1` (if refused -> **`R-B2-REFUSE`**) → verify **`2.00 -> 2.00`** confirm on sight (**proves `V3` active**) → press `OK` once → verify `PowerMsgDrawer` on sight → press `OK` once within 10–15 s → ~5 min burn (`R-MID` if stalled >= 15 min) → self-reboot into genuine stock `2.00`.
   - Take 1 normal test photo + confirm `2.00` version display.
3. **C1 (Stock Negative Control):** Enter `USER SETTING > FIRMWARE UPDATE` on stock card → press `OK` once → confirm `"Latest firmware already installed"` (`OlderVer` refusal restored!). *(If C1 unexpectedly shows `2.00 -> 2.00` confirm -> press **`CANCEL` once at `eStage=2`** [write-free abort], power OFF, STOP and report; do NOT press `OK`.)* Power OFF cleanly via power switch.
4. **C2 (Host Closure):** Re-run `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py` (`SUMMARY: 29 PASS, 0 FAIL`), confirm `SESSION_APPROVED=False` and all pinned SHAs unchanged (`git status` clean on tracked scripts).

---

## 7. Pre-Declared Stop, Abort, Wedge & Recovery Rules

| Rule | Trigger | Required Action |
|---|---|---|
| `R-SMOKE-PIN` | `SMOKE_RC=2` (pin/AST/path failure before USB) | **STOP.** Fix host/path before any future run; do NOT misread as retryable `R-SMOKE-LINK`. |
| `R-SMOKE-PRELINK` | `SMOKE_RC=1`, `GATE_RC=1`, `SMOKE PRE-LINK REFUSAL:` (no `reconnect:`/`OpenSession OK`) | Zero USB touched. At most 1 retry (within global 2-run S0 cap) after fixing GUI apps, using **fresh non-existing** `$LOGS0`/`$CONS0`. |
| `R-SMOKE-LINK` | S0 fails at `reconnect:` before `OpenSession OK` | `Errno 13` (`Access denied`): **NO retry tonight**, unplug USB, power OFF, STOP. Non-`Errno 13` transient (`0x201E`/timeout): at most 1 cold-boot retry (max 2 total S0 runs under go) with fresh logs. |
| `R-SMOKE-GUARD` | S0 fails AFTER `OpenSession OK` (incl. `BRN GUARD: REFUSING` or mid-sweep error) | Session opened -> **NO retry tonight**. Unplug after process exits, power OFF cleanly, STOP. (On `BRN GUARD: REFUSING`: never touch card while ON; power OFF, run host full-filesystem preflight before any future plan.) |
| `R-SMOKE-POSTCHECK` | `SMOKE_RC=0` with `GATE_RC=1` (e.g. `CloseSession -> 0x2002` or `SMOKE NOTE`) | **NO retry tonight**, unplug USB, power OFF, STOP. |
| `R-SMOKE-DETACH` | S0.5 unplug freezes / sticks on `USB` | Do NOT enter Firmware Update. Power switch OFF (battery pull ONLY if unresponsive) → STOP. |
| `R-PRIME-BAD` | A1 unexpectedly reaches `2.00 -> 2.00` confirm BEFORE key-swap | Press **`CANCEL` once at `eStage=2`** (write-free abort), power OFF, STOP. Do NOT plug USB or press `OK`. |
| `R-GRD2` | Guard exits `GRC=2` pre-spawn (no child `THE INVOCATION` line) | Zero USB/camera bytes sent -> fix pin/path/pre-existing file; STOP and report before any retry. |
| `R-GRD-HOSTDEATH` | Guard killed externally while detached child (`start_new_session=True`) may still run | **Never proceed to A4/A5.** Check `pgrep -f t443_live_wrapper`, wait for child exit (or 3600 s kill/reap), unplug USB, power OFF cleanly, STOP. |
| `R-RC1` | A3 wrapper `rc=1` | **ONLY** exact `REFUSED: no JPG handle found` allows 1 retry after full power-off + host card fix (`--expect candidate` `10 PASS`) + fresh cold A0. Any other `rc=1`, traceback, or `BRN GUARD: REFUSING` → STOP/`R-WEDGE`. |
| `R-WEDGE` / `R-DETACH-BAD` | Any PTP hang, `rc=99`, `GRC!=0` (`!= R-RC1`/`R-GRD2`), failed readback/restore, or stuck A4 detach | **STOP — no second wrapper run tonight.** Unplug USB, power cycle (battery pull ONLY if switch unresponsive) restores stock RAM. |
| `R-A5-RSA` / `R-A5-VER` | A5 post-key-swap refuses (`FIRMWARE FILE IS CORRUPTED` or `Latest firmware already installed`) | Non-destructive pre-flash refusal -> power OFF per screen, STOP (no retry loop). |
| `R-IDLE-PREOFF` | Idle auto-off or unexpected screen in Phase A **before** A7 burn `OK` | **Do NOT press `OK`** (nor `CANCEL` on unknown screen). NAND still holds **genuine stock `2.00`**. Power OFF and STOP. (If unsure whether A7 `OK` fired: zero power-ons, report immediately.) |
| `R-B2-REFUSE` | Phase B `B2` refuses stock card | `OlderVer` (`Latest firmware already installed`): `V3` not active -> power OFF, STOP (do not reflash another mod). `FIRMWARE FILE IS CORRUPTED`: power cycle once, verify Card A on host (`--expect stock` `9 PASS`), at most 1 retry; never run key-swap on candidate. |
| `R-B4-PREOFF` | Idle auto-off or unexpected screen in Phase B **before** B4 burn `OK` | **Do NOT press `OK`** (nor `CANCEL` on unknown screen). NAND still holds **Stage-1 candidate (NOT stock)**. Power OFF and STOP (fresh go required to resume revert; if a later check-boot fails, enter §9). |
| `R-MID` | Burn in A7 or B4 shows >= 15 min continuous no-progress OR explicit updater error screen | Never power off early merely because burn is slow. At 15 min no-progress or error screen: photograph screen + elapsed time, STOP and consult lead. Any H13 `.brn` requires a NEW explicit emergency owner go. |
| `R-SHOT-HANG` | Camera hangs / crashes (`DEAD>`) on Shot 1/2 in A9 | 1) Power OFF via power switch (**battery pull ONLY if switch unresponsive**; wait ~10 s). 2) While **OFF**, remove Card A, mount on Mac, verify FAT32 health / copy any partial captures to `build/captures/t510-stage1/`, and run `t510_card_prep.py --mode reload-stock --eject` (if Card A fails to mount or prep exits nonzero -> **STOP, do NOT insert a damaged card**). 3) Reinsert verified stock Card A while **OFF**, power ON once **without** pressing shutter (if UI fails to boot -> **§9 / `R-BOOT-UNCLASSIFIED`**, no further power cycles), then run **Phase B** stock menu revert via `V3`. |
| `R-BOOT-UNCLASSIFIED` | Post-install boot fails to reach UI after 1 power cycle and owner declines UART0 inspection | **STOP.** No repeated power cycles, no `.brn` card, never guess failure class from black LCD alone. |
| `R-NEITHER` | UART0 capture shows `stg%d chksum err` (incl. `stg29 chksum err` -> `0x4000F290: b .`), `final chksum err` (`0x4000F35C: b .`), `<computed> != 8e05`, `+0x44 != 3b15`, or post-load `DEAD>`/silence without `SPBoot>` | **Unrecovered class — STOP.** No `w`/`j`, no repeated power cycling, **no `.brn` card**. Save UART capture and report. |

---

## 8. Verbatim Owner Tier-3 Go & Day-of Attestation Template

*(Replace `YYYY-MM-DD` with the actual sitting calendar date and fill in the exact frozen plan commit & SHA-256 reported after `CONVERTED READY`.)*

```text
GO: Tier-3 live sitting authorized for T-510 (Stage-1 single-shot .RAW+.JPG + Phase B stock revert + C1 negative control + conditional §9 UART0 fallback) on YYYY-MM-DD.
- Frozen plan commit: [EXACT FROZEN COMMIT SHA]
- Plan file SHA-256: [EXACT PLAN FILE SHA-256]
- Signed Stage-1 candidate (t506-raw-stage1-signed.dat): 239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0
- Genuine stock 2.00 (FPUPDATE.DAT): 3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
- Wrapper (t443_live_wrapper.py): 93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85
- Driver (t443_session_driver.py, SESSION_APPROVED=False): b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8
- Guard (t489_usb_exclusivity_guard.py): 1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811
- Smoke (t489_ptp_smoke.py): a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3
- Card prep (t510_card_prep.py): b89aec9c7cb7e12838b47acf5f5d90628686374b9ff4445c2c631ea7b7821fd7
- Preflight (t510_session_preflight.py): f6bb0f19caa1bc25d1efce6fc19cda9c7bf2959364785f04fd46d99e8d3dd82a
- DNG tool (raw12_to_dng.py): 9909797d8b87d1fd4352f9254c5d96999151379061a07cdcb417622fba061e3f

RISK ACCEPTANCE:
- I have read §1 ("What was NOT emulated or tested") and explicitly accept the unrecovered "NEITHER" boot-hang risk (0x4000F290 / 0x4000F35C), CodeSentry / unmapped-check risk, and post-load DEAD> / H13-exclusion risk for this flash, as well as the untested live CDSP/VFS/RAW-capture risks.
- Conditional §9 UART0 authorization: listen-only TX classification at my election on post-install boot failure after 1 power cycle; interactive w/j authorized ONLY if every §9 Step 2 precondition holds (after powering OFF to reload stock Card A and wire BP TX -> 1k -> C2/C3-P2 RX).

DAY-OF ATTESTATION:
- Camera is OFF, USB unplugged, battery >= 80%.
- Card A contains zero *.brn and zero firmware* files anywhere, non-empty /EnablePTPAP.txt, DCIM/100_FUJI with >= 1 .JPG, and only the host-verified FPUPDATE.DAT for the active phase.
- Image Capture, Photos, and Preview have all been quit via Cmd+Q (never force-killed Preview); pgrep checks pass; I am physically at the camera for every press and both ~5-min burns (including C1 stock negative control).
- Card copy delegation for load-candidate / reload-stock via t510_card_prep.py: [owner runs OR lead authorized for exact pinned hashes].
```

---

## 9. Conditional UART0 `SPBoot>` Fallback (ONLY on Post-Install Boot Failure After 1 Power Cycle)

Triggered **ONLY** if cold boot after A8 (or post-`R-SHOT-HANG` recovery boot) fails to reach UI after 1 clean power cycle, and owner elects UART inspection (otherwise **`R-BOOT-UNCLASSIFIED`**):

1. **Step 1 — Listen-Only TX Classification (Camera OFF -> ON):** With camera **OFF**, open rear, wire **listen-only** (`C2/C3-P3 -> 1k -> BP IO5 RX`, `P1 -> GND`, **BP TX disconnected**, `115200 8N1`), power ON once and capture UART output.
   - If output shows `stg%d chksum err` (incl. `stg29 chksum err`), `final chksum err`, `DEAD>`, silence, or `SPBoot>` with `<computed> != 8e05` -> **`R-NEITHER` -> STOP** (power OFF, save log, no `w`/`j`, no `.brn`).
   - Proceed to Step 2 **ONLY** if output shows `Entering SP-Boot` / `SPBoot>` with `cksum: <computed> != <stored>` AND `<computed> == 8e05`.
2. **Step 2 — Power-OFF Stock-Card Reload & Interactive TX Wiring Transition:**
   - Power camera **OFF** cleanly first.
   - Remove Card A while **OFF**, run `t510_card_prep.py --mode reload-stock --vol /Volumes/<CARD> --camera-off-confirmed --eject` (`SUMMARY: 9 PASS, 0 FAIL`, `EJECT OK` — **mandatory** so Card A holds genuine stock `3c1c6629…`, NOT the Stage-1 candidate!), and reinsert stock Card A into the **still-OFF** camera.
   - Connect `BP TX (IO4) -> 1k -> C2/C3-P2 (RX)` (GND connected first; rear LCD/top-plate flexes + battery secured).
   - Power ON once into `SPBoot>`, re-verify `<computed> == 8e05` in banner, and run read-only pre-check dump:
     - `r l 0x40000b94 4` (record mismatched word)
     - `r l 0x40000b98 20` -> MUST match `[0000bde6, 0000cd8f, 0000d350, 000091e9, 0000b757]`
     - `r l 0x400006c4 4` -> MUST be `ea000016`
     - `r h 0x3f000042 2` -> MUST be `3896`
     - `r h 0x3f000044 2` -> MUST be `3b15`
   - Any mismatch -> **`R-NEITHER` -> STOP**. Never write `0x3F…`, never run `loadfw`/`cpuinv`, never stage `.brn`.
3. **Step 3 — One-Shot RAM Jump & Immediate Stock Revert:**
   - Only if every Step 2 check passed: `w l 0x40000b94 0x00008e05`, re-read `r l 0x40000b94 4 == 00008e05`, then `j 0x40000200` once.
   - Once Fujifilm UI appears: lift all UART probes away first, then immediately run **Phase B (`B1–B5`)** menu revert to genuine stock `2.00` (already on Card A from Step 2!) **without powering off**.

---

## 10. Written Dispositions on T-511 Round-1 Plan-Critic Review (`5e4a375e…`)

| Item | Severity | Disposition | Concrete Change Made |
|---|---|---|---|
| `E1` | Blocking | **Accepted & Fixed** | Added `/build/captures/` to `.gitignore` and verified `build/captures/t510-stage1/*.{RAW,JPG,dng}` ignored via `git check-ignore -v`. |
| `E2` | Blocking | **Accepted & Fixed** | Rewrote §9 into explicit Step 1 (listen-only), Step 2 (power camera OFF -> `reload-stock` Card A -> wire `BP TX (IO4) -> 1k -> C2/C3-P2 (RX)` -> full pre-checks incl. `0x40000b94` & `0x3f000042==3896` & `0x3f000044==3b15`), Step 3 (`w l` + `j` + immediate Phase B on already-staged stock Card A). Added `R-BOOT-UNCLASSIFIED` and explicit `stg29 chksum err` / `R-NEITHER` boundary. |
| `E3` | Blocking | **Accepted & Fixed** | Added `set +e` (`NO set -e`), repo-relative `$LOGS0`/`$CONS0`/`$LOGA3`/`$CONA3`/`$GA3` assignments + `echo` of RCs, A3 pre-launch `pgrep` logging + `$GA3` `suppressor: killall error` audit, and full §7 partitions (`R-SMOKE-PIN`, `R-SMOKE-PRELINK`, `R-SMOKE-GUARD`, `R-SMOKE-POSTCHECK`, `R-GRD2`, `R-GRD-HOSTDEATH`, `BRN GUARD: REFUSING`). |
| `E4` | Blocking | **Accepted & Fixed** | Restored `R-MID` (15-min stall / error screen), `R-PRIME-BAD`, `R-A5-RSA`/`R-A5-VER`, `R-B2-REFUSE`, C1 unexpected-confirm `CANCEL`, `eStage=1` non-write-free `CANCEL` warning, and separated `R-IDLE-PREOFF` (NAND stock) vs `R-B4-PREOFF` (NAND candidate). |
| `E5` | Blocking | **Accepted & Fixed** | Expanded `R-SHOT-HANG` with battery-pull escalation, OFF Card A FAT32 check + `reload-stock` refusal gate before Phase B, 1 cold boot without shutter (-> §9/`R-BOOT-UNCLASSIFIED` on fail), and pre-declared non-hang `0 .RAW` outcome in A10. |
| `E6` | Blocking | **Accepted & Fixed** | Required explicit manual `< 1.0 s` shutter (flash OFF) or second lit `< 1.0 s` scene for A9 Shot 2 (banning Auto-AE covered-lens); updated A10 `raw12_to_dng.py` workflow to check filename/size & full `(W, H)` list before explicit `--bits`/`--cfa`/`[--shift4]` convert, and decoupled Phase B revert from offline DNG tuning. |
| `N1`–`N7` | Non-blocking | **Accepted & Fixed** | Cited `T-509` + CodeSentry/mid-burn/out-of-scope modes + exact live `n` counts + exact sizes/paths (`N1`); split `pgrep -xl` checks + pre-A3 guard/wrapper SHA check (`N2`); added `N3` `.RAW` survival test (`35 PASS, 0 FAIL`) + card-prep failure refusal note; applied `N4` defensive polish to `t510_session_preflight.py` (`f6bb0f19…`) & `t510_card_prep.py` (`b89aec9c…`) and refreshed all pins; documented interpreter split + canonical log header (`N5`); added S0.1 card-error rule & A2->A6 zero-touch reminder (`N6`); added C1 + conditional §9 UART0 + date note to §8 go template (`N7`). |
