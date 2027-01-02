# Plan-Critic Round-2 Conversion Check: T-510 Stage-1 Single-Shot `.RAW`+`.JPG` Live Session Plan (T-511 / Linear XHF-769)

- **Reviewer role:** Fresh-context `plan-critic` (pure offline, read-only verification; zero camera/USB/SD-card/Volumes/Linear/git-write actions)
- **Date:** 2027-01-01
- **Frozen commit verified:** `e482b4aa9285f34c5b303cd25bc733e173de06ff` (clean worktree verified before report write)
- **Frozen plan file:** `research/plans/2027-01-01-t510-raw-stage1-session-plan.md` (SHA-256 `71d96cd392694c15f92c661a718e4b46a673e26026c02e4241f94da847839a0e`)
- **Prior critique:** `research/critiques/2027-01-01-t510-raw-stage1-plan-critique.md` (SHA-256 `5e4a375e4997d5e69e897df3b74ee4bae7afd758a3495ab14cc1387361fb8c91`, verdict `EDITS REQUIRED`)
- **Verdict:** **`CONVERTED READY`** (`E = 0` blocking findings; `N = 0` open non-blocking items on exact commit `e482b4aa9285f34c5b303cd25bc733e173de06ff`)

> **HOLD REMAINS ACTIVE UNTIL OWNER TIER-3 GO:** `CONVERTED READY` clears the plan-critic gate only. No camera, USB, SD-card, `/Volumes`, or flash action is authorized until the owner issues a single explicit Tier-3 go + day-of attestation naming exact frozen commit `e482b4aa9285f34c5b303cd25bc733e173de06ff`, plan SHA-256 `71d96cd392694c15f92c661a718e4b46a673e26026c02e4241f94da847839a0e`, actual calendar sitting date, and every pinned hash in §8.

---

## 1. Exact Pinned Artifacts Verified on `e482b4aa9285f34c5b303cd25bc733e173de06ff`

| Artifact | Path | Observed Size (B) | Observed SHA-256 | Matches Plan §2/§8 |
|---|---|---:|---|---|
| Frozen plan | `research/plans/2027-01-01-t510-raw-stage1-session-plan.md` | — | `71d96cd392694c15f92c661a718e4b46a673e26026c02e4241f94da847839a0e` | Yes (target commit `e482b4aa…`) |
| T-510 preflight | `scripts/patches/t510_session_preflight.py` | 19,498 | `f6bb0f19caa1bc25d1efce6fc19cda9c7bf2959364785f04fd46d99e8d3dd82a` | Exact match (§2, §3, §8, and `t510_card_prep.py:PREFLIGHT_SHA`) |
| T-510 card prep | `scripts/images/t510_card_prep.py` | 16,236 | `b89aec9c7cb7e12838b47acf5f5d90628686374b9ff4445c2c631ea7b7821fd7` | Exact match (§2, §3, §8) |
| T-510 card prep tests | `tests/t510_card_prep_test.py` | — | `d7b82d4bbd6deb9c34bf56896f1965c8e47c8fbb4627c4e4f34b06710bab8114` | Verified (`35 PASS, 0 FAIL`) |
| All 24 pinned files | `t510_session_preflight.py` `PINS` | — | All 24 SHAs + 5 AST/len checks | `SUMMARY: 29 PASS, 0 FAIL` (exit `0`) |

---

## 2. Item-by-Item Closure Verification (`E1`–`E6`, `N1`–`N7`)

| ID | Finding | Status | Independent Verification on `e482b4aa9285f34c5b303cd25bc733e173de06ff` |
|---|---|---|---|
| `E1` | `build/captures/t510-stage1/` not git-ignored | **CLOSED** | `.gitignore` line 36 adds `/build/captures/`. `git check-ignore -v build/captures/t510-stage1/DSCF0001.{RAW,JPG,dng}` returns `.gitignore:36:/build/captures/` on all three paths. |
| `E2` | §9 UART0 one-card deadlock, missing power-OFF TX transition & `R-BOOT-UNCLASSIFIED` | **CLOSED** | §9 rewritten into Step 1 (listen-only TX), Step 2 (power OFF -> OFF Card A `t510_card_prep.py --mode reload-stock --eject` `9 PASS` -> wire `BP TX (IO4) -> 1k -> C2/C3-P2 (RX)` -> power ON once -> full pre-check dump `r l 0x40000b94 4`, `r l 0x40000b98 20` [verified decimal `20` = `0x14` B = 5 words via T-464 `0xC9C0` `base=0`], `0x400006c4==ea000016`, `0x3f000042==3896`, `0x3f000044==3b15`), Step 3 (`w l` + `j` -> lift probes -> immediate Phase B revert on already-staged stock Card A). `R-BOOT-UNCLASSIFIED` and explicit `stg29 chksum err` / `R-NEITHER` boundary added. |
| `E3` | S0/A3 `NO set -e`, repo-relative log paths, A3 `pgrep` logging, missing S0/A3 §7 partitions | **CLOSED** | `set +e` added to §4.2 and §5.3; repo-relative `$LOGS0`/`$CONS0`/`$LOGA3`/`$CONA3`/`$GA3` assignments + `echo` of RCs added; A3 includes guard/wrapper SHA re-check, logging all 3 GUI `pgrep -xl` checks + informational `ptpcamerad` into `$LOGA3`, and `grep -c "suppressor: killall error" "$GA3" \|\| true`. §7 adds `R-SMOKE-PIN`, `R-SMOKE-PRELINK`, `R-SMOKE-GUARD` (incl. `BRN GUARD: REFUSING`), `R-SMOKE-POSTCHECK`, `R-GRD2`, and `R-GRD-HOSTDEATH`. |
| `E4` | Missing `R-MID`, `R-PRIME-BAD`, `R-A5-RSA`/`R-A5-VER`, B2/C1 refusal rules, `eStage=1` cancel warning, `R-IDLE-PREOFF`/`R-B4-PREOFF` split | **CLOSED** | All restored in §5, §6, and §7; `eStage=1` `B:\USER_RES` cancel warning added in A0; `R-IDLE-PREOFF` (NAND still genuine stock `2.00`) and `R-B4-PREOFF` (NAND still Stage-1 candidate — NOT stock) separated cleanly. |
| `E5` | `R-SHOT-HANG` battery pull, Card A FAT32 check, cold-boot check, non-hang `0 .RAW` case | **CLOSED** | `R-SHOT-HANG` details switch OFF / battery-pull-only-if-unresponsive -> OFF Card A FAT32 & `reload-stock` refusal check -> 1 cold boot without shutter (-> §9/`R-BOOT-UNCLASSIFIED` on boot fail) -> Phase B revert. A10 explicitly handles non-hang `0 .RAW` outcome and still proceeds to Phase B. |
| `E6` | A9 Shot 2 dark-frame AE trap & A10 `raw12_to_dng.py` CLI trap | **CLOSED** | A9 bans Auto-AE covered-lens shooting and requires explicit manual shutter `< 1.0 s` (flash OFF) or second lit `< 1.0 s` scene. A10 checks filename/size first (`*_16b.RAW` -> `--bits 16`, omit `--shift4`), runs `inspect` without `--auto` to review full `(W, H)` list before explicit `--width`/`--height`/`--cfa` `convert`, and decouples Phase B stock revert from offline DNG tuning. |
| `N1`–`N7` | All 7 non-blocking items | **CLOSED** | `T-509` + CodeSentry/mid-burn/out-of-scope modes + accurate live `n` counts + full paths/sizes (`N1`); separate `pgrep -xl` checks + pre-A3 guard/wrapper SHA check (`N2`); `PASS 033` `.RAW` survival test + fail-closed card-prep refusal note (`N3`); `t510_session_preflight.py` `ValueError` -> `rc=2` & `t510_card_prep.py` pre-delete `reload-stock` safety walk + `clean-candidate` dir `fsync` + `.is_file()` checks (`N4`); interpreter split + canonical log header contract (`N5`); S0.1 card-error rule + A2→A6 zero-touch reminder (`N6`); C1 + conditional §9 UART0 + date note in §8 Go template (`N7`). |

**Regression check:** Inspected the entire 300-line frozen plan, updated `.gitignore`, `t510_session_preflight.py`, and `t510_card_prep.py` for newly introduced defects. **None found (`E = 0`).**

---

## 3. Exact Offline Verification Commands & Observed Outputs on `e482b4aa…`

```text
$ git rev-parse HEAD
e482b4aa9285f34c5b303cd25bc733e173de06ff

$ git status --short
(empty — clean worktree)

$ git check-ignore -v build/captures/t510-stage1/DSCF0001.RAW build/captures/t510-stage1/DSCF0001.JPG build/captures/t510-stage1/DSCF0001.dng
.gitignore:36:/build/captures/	build/captures/t510-stage1/DSCF0001.RAW
.gitignore:36:/build/captures/	build/captures/t510-stage1/DSCF0001.JPG
.gitignore:36:/build/captures/	build/captures/t510-stage1/DSCF0001.dng

$ shasum -a 256 research/plans/2027-01-01-t510-raw-stage1-session-plan.md scripts/patches/t510_session_preflight.py scripts/images/t510_card_prep.py tests/t510_card_prep_test.py
71d96cd392694c15f92c661a718e4b46a673e26026c02e4241f94da847839a0e  research/plans/2027-01-01-t510-raw-stage1-session-plan.md
f6bb0f19caa1bc25d1efce6fc19cda9c7bf2959364785f04fd46d99e8d3dd82a  scripts/patches/t510_session_preflight.py
b89aec9c7cb7e12838b47acf5f5d90628686374b9ff4445c2c631ea7b7821fd7  scripts/images/t510_card_prep.py
d7b82d4bbd6deb9c34bf56896f1965c8e47c8fbb4627c4e4f34b06710bab8114  tests/t510_card_prep_test.py

$ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py
SUMMARY: 29 PASS, 0 FAIL   (exit 0)

$ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py --self-test
SELF-TEST SUMMARY: PASS (0 failures)   (exit 0)

$ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t510_card_prep_test.py
... PASS 032: nested FPUPDATE*.bak refused pre-delete in reload-stock -> rc=3 (FPUPDATE.DAT untouched)
... PASS 033: N3: DCIM/100_FUJI/DSCF0027.RAW + .JPG survive reload-stock & pass --expect stock (9 PASS)
SUMMARY: 35 PASS, 0 FAIL   (exit 0)

$ PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B scripts/patches/t510_session_preflight.py --card /tmp/nonexistent
usage: --card /Volumes/<CARD> --expect candidate|stock
NO_EXPECT_RC=2
```
