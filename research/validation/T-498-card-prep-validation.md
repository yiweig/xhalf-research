# T-498 Rev 2.1 — Independent validation of host-only SD card prep script + plan gate parity

**Date:** 2027-01-01
**Validator:** independent-validator subagent (fresh code; no import/reuse of builder's `tests/t498_card_prep_test.py`)
**Commit under test:** `e22a102d310fdd127e8aff51efa8c3530266c70a` (working tree clean for all pinned paths before and after)
**Verdict:** **PASS** (146 PASS, 0 FAIL own fresh suite; 31 PASS / 25 PASS / 2× flash_gate PASS re-run read-only; two MINOR non-blocking text findings — see Findings)

## Scope (explicit)

Host-only SD card prep script (`scripts/images/t498_card_prep.py`) behavior on offline fixtures + Rev 2.1 plan gate parity (3 `sh` block identity and §2.1–§2.3 pin table identity vs parent `2d01372`).

**This is NOT a new flash-readiness review of a new image hash.** T-483 flash-readiness on the unchanged candidate image `579872bb…a9a4` remains the image's flash-readiness basis. No image, script, plan, or existing file was edited; no Linear writes; no commit/push.

## Pinned inputs verified (before and after all tests)

| Artifact | Path | SHA-256 (before = after) |
|---|---|---|
| Script under test | `scripts/images/t498_card_prep.py` | `5c4b4b3e79fb06980e508a3aafaa3a548163b3d2b5acb4f2bcd8ace1d3726a08` |
| Preflight dependency | `scripts/patches/t482_session_preflight.py` | `691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d` |
| Stock image | `firmware/original/2.00/FPUPDATE.DAT` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| Candidate image | `build/images/t482-v1v3-proving-signed.dat` | `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` |
| Rev 2.1 plan | `research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md` | `acf77b0eae42c16949025f61885ce193d90c8fd1769a4b57dbb302b7503287aa` |
| Parent Rev 2 plan @`2d01372` | `research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md` | `fb700b14bc33c02b67916e7dc455f02b24161fe61c8ba217398b74a774e33172` (working tree == `git show 2d01372:` blob) |
| Builder test (SHA claim only; NOT run/imported as proof) | `tests/t498_card_prep_test.py` | `4232153e0e5c697d8c473a2788286637bdf60f3176efe531ea434ed61a604e57` (matches plan §3.2) |

All hashes match pinned values. HEAD == `e22a102d310fdd127e8aff51efa8c3530266c70a`. Both images 165,795,434 B. `/Volumes` on macOS is not a symlink (`os.path.realpath("/Volumes") == "/Volumes"`, read-only check; `/tmp` → `/private/tmp` confirmed so the script's `realpath(raw) != abspath(raw)` gate would correctly reject a symlinked production path; temp fixtures were created under `/private/var/folders/6v/…/T/` with resolved paths).

## Deliverable test script

`tests/t498_validate_card_prep.py` — fresh code, run from repo root:

```
python3 -B tests/t498_validate_card_prep.py
→ SUMMARY: 146 PASS, 0 FAIL   (EXIT=0)
```

(Final script run twice: 141 PASS/0 FAIL before 5 additional checks were appended; 146 PASS/0 FAIL final. Deterministic; cleans its own temp dir.)

Safety of the harness: every `run()` call injects fake `ismount_fn`, fake `usb_camera_present_fn`, fake `eject_fn`, and a temp `vols_root`; repo images were only read or hardlinked read-only into temp fixtures; the corrupt-copy mutant writes only to a freshly created `dst` after asserting `st_ino(dst) != st_ino(src)`; CLI subprocess tests use only `--help`, omitted-flag, invalid-mode, and temp/nonexistent paths (never a real `/Volumes` path). **No real SD card, real `/Volumes`, `diskutil`, `ioreg`, or camera was touched.**

### Coverage and results (all PASS)

**Happy paths (real preflight subprocess, default `run_preflight`)**
- `clean-candidate`: rc 0; stdout has `SUMMARY: 8 PASS, 0 FAIL` and `CARD_PREP PASS: mode=clean-candidate`; real preflight invoked once with `expect=candidate`; ONLY exact literal `FW_TEMP.DAT`, `._FW_TEMP.DAT`, `._FPUPDATE.DAT` removed; root `FPUPDATE.DAT` survives as the *same* hardlink inode (never written); unrelated `EnablePTPAP.txt` (`1\n`), `NOTE.TXT`, `READ_ME.TXT`, `MISC/info.txt`, `DCIM/100_FUJI/DSCF0001.JPG` byte-identical; near-name files `FW_TEMP.DAT.bak` and `X_FW_TEMP.DAT` preserved (proves no glob/prefix matching); no entries added/renamed; idempotent rerun with temps absent rc 0 + 8 PASS; eject not called without `--eject`.
- `reload-stock`: rc 0; `SUMMARY: 8 PASS, 0 FAIL`; `CARD_PREP PASS: mode=reload-stock`; preflight called once `expect=stock`; card root `FPUPDATE.DAT` becomes exact stock SHA/size as an *independent* new file (`st_ino != repo stock inode`, `st_nlink == 1`); repo stock inode/nlink unchanged; temps/sidecars absent; no AppleDouble `._FPUPDATE.DAT` created; exactly one `FPUPDATE*` at root; `EnablePTPAP.txt`/`NOTE.TXT`/JPEG preserved; 2 `os.fsync` calls observed (file + dir); independent direct preflight subprocess `--card <fixture> --expect stock` → 8 PASS rc 0.
- Bad stock source mutant (`m.STOCK_SRC` → temp bogus file): rc 3, message `pinned stock source file failed SHA/size check`; card candidate + `FW_TEMP.DAT` NOT deleted — proves stock-source hash is checked BEFORE any unlinking (code order line 165 before 168–173).
- Preflight SHA pin mutant (`m.PREFLIGHT` → temp file with wrong SHA): rc 4, `preflight script SHA mismatch`, `POST-CHECK FAIL (rc=4)`, no `CARD_PREP PASS`; root candidate untouched.

**`--eject` behavior** (injected `eject_fn`/`ismount_fn`)
- (i) `eject_fn` rc 0 but `ismount` still True → rc **5**, `EJECT FAIL` printed, NO `EJECT OK`, NO `CARD_PREP PASS`; `eject_fn` called once with the real vol path.
- (ii) `eject_fn` rc 0 and unmounted → rc **0**, `EJECT OK` and `CARD_PREP PASS: mode=clean-candidate` printed.
- (iii) `eject_fn` nonzero rc (mounted) → rc **5**, no `EJECT OK`.
- (iii-b) `eject_fn` nonzero rc but unmounted → still rc **5** (both disjuncts enforced).

**Boundary / adversarial refusals** (each asserts exact reason message AND snapshot-unchanged card state, preflight/eject not called)
- camera `04cb:030a` present (`usb=True`): rc 2, `REFUSE (rc=2)`, `camera USB PTP device (04cb:030a)`; card unchanged incl. `FW_TEMP.DAT`.
- symlinked path component (symlinked `alias_vols` parent): rc 2 `absolute non-symlinked path`; target fixture unchanged.
- `--vol` itself a symlink: rc 2 `absolute non-symlinked path`; target fixture unchanged.
- `--vol` = injected `/Volumes` root or nested subdir: rc 2 `must be a direct child of …`; nothing changed.
- `ismount` False: rc 2 `not an active mountpoint`; card unchanged.
- `camera_off_confirmed=False`: rc 2 `--camera-off-confirmed is required`; card unchanged.
- unknown mode: rc 2 `unknown mode`.
- `clean-candidate` root `FPUPDATE.DAT` is a symlink to external sentinel: rc 3 `clean-candidate requires existing root FPUPDATE.DAT regular non-symlink file`; symlink never followed/unlinked; sentinel SHA intact; ALL card entries unchanged (no temp/sidecar deleted).
- `reload-stock` root `FPUPDATE.DAT` is a symlink to external sentinel: rc 3 `refuse to remove non-regular/symlink entry`; sentinel + symlink + temps/sidecars ALL unchanged (refused before any unlink).
- dangling symlink `FW_TEMP.DAT` (target nonexistent): Python `os.path.lexists` True / `exists` False; rc 3 `refuse to remove non-regular/symlink entry`; dangling link untouched, card unchanged. **Bash `test ! -e` on the same dangling symlink returns absent** — see Observation O3.
- directory target `._FW_TEMP.DAT` with earlier valid regular `FW_TEMP.DAT`: rc 3; **`FW_TEMP.DAT` still present** → full all-target pre-validation before ANY unlink proven. Same for `reload-stock` with `._FPUPDATE.DAT` directory: rc 3, root candidate `FPUPDATE.DAT` (same inode) + temps survive.
- FIFO at `FW_TEMP.DAT` (`os.mkfifo`): rc 3 non-regular refusal; FIFO never opened/blocked/unlinked.
- wrong candidate SHA (and wrong size) at root in `clean-candidate`: rc 3 `root FPUPDATE.DAT is not exact candidate`; `FW_TEMP.DAT` still present; preflight not called.
- stale/corrupt copy mutant in `reload-stock` (wrapped `copyfile` copies then flips one byte in the new dst; asserts dst inode != source inode): rc 3 `copied card FPUPDATE.DAT failed SHA/size verification`; preflight and eject NEVER called; corrupt card copy is wrong SHA / correct size; repo stock hash untouched.
- nested `DCIM/FPUPDATE.DAT`, nested `DCIM/fpupdate_old.dat`, nested `DCIM/100_FUJI/EVIL.BRN` (real preflight): rc 4 (`POST-CHECK FAIL`), preflight FAIL for exactly-one-FPUPDATE / zero-`.brn`, NO `EJECT OK`, NO `CARD_PREP PASS`; root candidate and nested file untouched; injected eject bomb proves eject never reached.
- missing `EnablePTPAP.txt` with valid candidate SHA: rc 4, real preflight `SUMMARY: 7 PASS, 1 FAIL`, `POST-CHECK FAIL`, no `CARD_PREP PASS`; temp/sidecars cleaned before preflight (observed), root candidate inode untouched, `EnablePTPAP.txt` still absent, eject not called. **Accepted** (see Observation O4).

### Plan claims vs code (§3.2 line 163, line 168–169, S0.0/S0.1/B0/B4 rows, §14.2 N2, §14.4, §14.5)

| Plan claim about script | Code reality | Result |
|---|---|---|
| Modes `clean-candidate` / `reload-stock`, flags `--mode/--vol/--camera-off-confirmed/--eject` | argparse lines 226–232 | PASS |
| Missing `--camera-off-confirmed` refused rc 2 | lines 124–126 | PASS |
| `--vol` symlinked / not direct child of real `/Volumes` / not active mountpoint → rc 2 | lines 131–142 | PASS |
| Camera `04cb:030a` on IOUSB bus → refuse (1227=0x04CB, 778=0x030A via read-only `ioreg -p IOUSB -l -w 0`) | lines 63–66, 143–145 | PASS (code-read + injected refusal test; real `ioreg` not run against a camera) |
| `clean-candidate` removes only literal `FW_TEMP.DAT`, `._FW_TEMP.DAT`, `._FPUPDATE.DAT`; never `FPUPDATE.DAT`; no globs | lines 47, 149–162 | PASS |
| Candidate SHA verified before deletion | lines 151–156 before loop 158–161 | PASS |
| Preflight `--expect candidate` 8 PASS | lines 193–203 | PASS (real preflight) |
| `reload-stock` hashes pinned stock source BEFORE deleting card candidate | lines 164–173 | PASS (ordering mutant test) |
| Pre-validates ALL targets (regular non-symlink) before deleting ANY | `pre_validate_targets` lines 85–96 called before loop | PASS (dir-target ordering tests both modes) |
| `shutil.copyfile` (no AppleDouble) + fsync file and dir | lines 178–179, 99–109 | PASS (no `._` created; 2 fsyncs observed) |
| SHA-pinned preflight expecting `8 PASS, 0 FAIL` | lines 74–82, 194–203 | PASS (pin mutant rc 4) |
| `FW_TEMP.DAT`/`._*` absent before AND after preflight | lines 188–191, 205–208 | PASS |
| `--eject` runs eject and confirms unmounted; failure rc 5, no `EJECT OK` | lines 210–217 | PASS |
| Return codes (docstring): 2 precondition, 3 card-content, 4 post-check/preflight, 5 eject | lines 124–222 | PASS (all observed) |
| No path deleted outside `/Volumes/<CARD>/` root; no repo `firmware*` touched | targets constructed as `real / name` + parent/name sanity; only repo access is read-only hashing/copy source | PASS (code-read + git/hash post-checks) |

### Independent plan gate parity (not trusting `tests/t498_rev21_plan_gate_test.py`)

- Working-tree parent Rev 2 plan bytes == `git show 2d01372:research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md` bytes (so comparing against the working-tree parent is equivalent to `2d01372`).
- Exactly 3 fenced ```` ```sh ```` blocks in both files; each block byte-identical between `git 2d01372` and Rev 2.1; SHA-256s equal the §14.1 recorded values:
  - block 0 `8057cedc1fb303f479ebdedb9653aaf8640313bce7c4596ff10483dae67abbef`
  - block 1 `8fb794189b7a109a3f7035f8761a484bafa82dc89bfaa7e36971d00aec8cce41`
  - block 2 `3d19e0f3f52024d1a0fba2006e11e6831759d9a16c4ee6a8b35b0f68ee6c2880`
- §2.1–§2.3 pin section (`### 2.1 Image pins` … `## 3. Pre-flight gates`) byte-identical between `git 2d01372` and Rev 2.1.
- `tests/t495_s0_gate_test.py` unchanged between `2d01372` and `e22a102` (`git diff --quiet` rc 0).

## Existing read-only suites re-run (exact commands and results)

| Command | Result |
|---|---|
| `python3 -B tests/t498_rev21_plan_gate_test.py` | rc 0; `SUMMARY: 31 PASS, 0 FAIL`; 3 BLOCK lines match; `§2.1–§2.3 pin tables byte-identical to 2d01372: True` |
| `python3 -B scripts/patches/t482_session_preflight.py` | rc 0; `SUMMARY: 25 PASS, 0 FAIL`; `PASS  driver SESSION_APPROVED is False (AST, not imported): False`; `PASS  driver GO_REQUIRED unchanged: 'OWNER-GO-T443-DRYRUN'` |
| `.venv/bin/python3 -B scripts/images/flash_gate.py build/images/t482-v1v3-proving-signed.dat` | rc 0; `VERDICT: PASS` (all stage sums pass; container sum 0) |
| `.venv/bin/python3 -B scripts/images/flash_gate.py firmware/original/2.00/FPUPDATE.DAT` | rc 0; `VERDICT: PASS` |

Image hashes re-verified identical after all runs.

## Hardlink / repo-integrity safety confirmed

- Repo stock & candidate: initial `st_nlink = 1`, `st_ino` recorded; after all tests `st_nlink = 1`, same inode, same SHA-256; fixture hardlinks all unlinked via temp-dir cleanup (temp dir confirmed removed).
- Mutant tests never wrote through a hardlink: corrupt-copy mutant only wrote to the newly created `dst` after asserting distinct inode; sentinel files stayed in temp space outside the fixture vol.
- `git status --porcelain` and `git diff --exit-code` clean for all pinned paths before and after tests.

## Findings

1. **MINOR (plan text, NOT the script) — unexpanded hash placeholders in Rev 2.1 §14.2/§14.4/§14.5.** The plan contains the literal text `` `" + CARD_SCRIPT_SHA + "` `` three times (rows §14.2 N2 ×2, §14.4 bullet, §14.5 item 2) and `` `" + CARD_TEST_SHA + "` `` once (§14.2 N2). The concrete script SHA `5c4b4b3e…6a08` appears only once in the plan (§3.2 line 163); the concrete test SHA appears once (§3.2 line 163). Impact: §14.5 item 2 is a "must appear verbatim in go" requirement asking for the host card script SHA and currently carries a placeholder instead of the value; a go drafter must source it from §3.2. No behavior impact on the script or gate. Recommendation: substitute the literal SHAs in the plan before freeze (plan-critic is reviewing in parallel).
2. **MINOR (script docstring only) — nested `FPUPDATE*` grouped under "exit 3 … nothing deleted".** The module docstring lists `any nested FPUPDATE* exists` under "Hard refusals (exit 2 precondition / exit 3 card-content precondition, nothing deleted)". Actual behavior (verified): nested `FPUPDATE*`/`.brn`/`firmware*` is caught by the SHA-pinned preflight, returning **rc 4** (`POST-CHECK FAIL`) **after** the intended temp/sidecar cleanup; the nested file, root candidate, and unrelated files are never deleted and eject is never reached. The plan text (§3.2 line 163, §14.4 bullet "script refuses nested `FPUPDATE*` via preflight") describes this correctly, and the S0.0/B0 gate stops on any `rc != 0`. Behavior is safe/plan-consistent; only the docstring bullet is imprecise. No script change required for readiness; optional docstring fix.
3. **Observation O3 (prose shorthand, not a defect) — `test ! -e` vs `os.path.lexists`.** Bash `test ! -e` returns true (absent) for a *dangling* symlink, while the script's `os.path.lexists` sees it and refuses rc 3 on `FW_TEMP.DAT`/`._*` names (verified both experimentally). The script is stricter/safer than the plan's `test ! -e` shorthand; plan prose describing "explicit `test ! -e` checks" should be read as property absence (lexists) for regular files.
4. **Observation O4 — accepted sequencing subtlety.** `clean-candidate` with valid candidate SHA but missing `EnablePTPAP.txt` (or nested `FPUPDATE*`/`.brn`) deletes `FW_TEMP.DAT`/sidecars *before* preflight fails (rc 4). **Grade: PASS-acceptable** — the deletions are exactly the authorized literal temp/sidecar cleanup (idempotent; rerun after fixing card state is safe), root candidate and all unrelated/pre-existing files are untouched, preflight failure returns rc 4 before eject, and the plan's S0.0/S0.1/B0 gates stop on `rc != 0` with the card out of the camera and camera OFF. No unsafe state can reach the camera. (A preflight-first ordering would avoid any card write on a doomed run, but is not required for safety.)

## What was NOT tested

- Real physical SD card mount/eject behavior, real `diskutil eject` against a USB card reader, or mount-cache timing.
- Live `ioreg` USB enumeration against an attached camera (`real_usb_camera_present` was tested only via injected returns + code-read that decimal 1227/778 == `0x04CB`/`0x030A` and the CLI path that refuses before USB check).
- Live camera, PTP, or any on-device action.
- macOS Finder-created AppleDouble behavior on a real card (script itself uses Python `shutil.copyfile`; fixture-verified no `._` is created).
- TOCTOU races between pre-validation and unlink/copy.
- The builder's `tests/t498_card_prep_test.py` 20-PASS claim was not re-run or relied on (only its SHA checked against the plan); this validation makes no claim about that test beyond its hash.
- Plan-critic textual review of Rev 2.1 (parallel task); findings above cover only script/claims parity observed here.

## Reproduction

```
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 -B tests/t498_validate_card_prep.py          # SUMMARY: 146 PASS, 0 FAIL, exit 0
python3 -B tests/t498_rev21_plan_gate_test.py        # SUMMARY: 31 PASS, 0 FAIL
python3 -B scripts/patches/t482_session_preflight.py # SUMMARY: 25 PASS, 0 FAIL
.venv/bin/python3 -B scripts/images/flash_gate.py build/images/t482-v1v3-proving-signed.dat
.venv/bin/python3 -B scripts/images/flash_gate.py firmware/original/2.00/FPUPDATE.DAT
shasum -a 256 scripts/images/t498_card_prep.py scripts/patches/t482_session_preflight.py \
  firmware/original/2.00/FPUPDATE.DAT build/images/t482-v1v3-proving-signed.dat \
  research/plans/2027-01-01-v1v3-proving-session-plan-rev2-1-replay.md
```
