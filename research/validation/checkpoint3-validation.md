# Checkpoint-3 pre-commit validation — independent validator report

**Task:** checkpoint-3 pre-commit pass, 2026-12-06 (owner direction).
**Document under test:** `research/checkpoints/2026-12-06-checkpoint-3.md` (untracked, pre-commit).
**Role:** independent validator. Read-only on the repo and the git-ignored artifacts; no new research beyond re-deriving the listed claims; nothing live; nothing written to Linear or Notion (two read-only Linear issue reads, below, for citation titles only).
**Date:** 2026-12-06.

## Verdict first

- **BLOCKERS: none.** No held route from a post-handoff APP failure back to the card path was found; the 0x80/0x82 condition matches the bytes; no SHA/path mismatch in section 6; every load-bearing section-3 claim carries a grade and a link to a validated record.
- **FIT TO COMMIT: YES** — the checkpoint's load-bearing claims reproduce from the pinned bytes. Five non-verdict-changing defects are listed in section 8 (script-coverage overstatement, three prose slips, one simplification); none changes a verdict.

## 1. Inputs and method

Pinned bytes (re-hashed before any content check; a mismatch would exit 2):

| Input | Size | SHA-256 |
|---|---|---|
| APP slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD slice `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| Composed PA-0 page `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| Captured header (F100 text) `research/captures/f100-discriminator-2026-12-03.txt` | 2,926 | `b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9` |
| Measured strap read `research/captures/t300-strap-block-2026-12-03.txt` | 1,899 | `711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6` |

Method: my own A32 field decoders and branch/literal arithmetic (no capstone in the suite script; capstone was used only in manual cross-checks), my own capture parsers, my own censuses. The analyst scripts were re-run for comparison, never used as validation. Address/base mutants (Failure F107 gate) are included for every compare/load-selects-branch claim (R1k, S1f, S2b6, Q32b).

## 2. Claim 1 — the Part-1 reconciliation (section 3.3): PASS

### (a) The 0x80/0x82 condition — PASS

My own decodes of the UPD bytes:

- `0x4000FB24 = E2040407` — DP-imm opcode AND, Rn=4, Rd=0, imm `ror32(0x07, 8) = 0x07000000`; `0x4000FB28 = E3500402` — CMP r0, `ror32(0x02, 8) = 0x02000000`; `0x4000FB30 = 13A00080` (cond NE, MOV #0x80); `0x4000FB34 = 03A00082` (cond EQ, MOV #0x82); `0x4000FB38 = E3A01082` (MOV r1,#0x82, the RMW mask — omitted by the checkpoint script, checked here).
- Descriptor enumeration from the bytes (not from hardcoded classes): the six `moveq r4,#imm` at `0x4000F350/36C/394/3B0/3CC/3F4` carry `0x01000000/0x02000000/0x08000000/0x81000000/0x82000000/0x88000000`; the four `orreq` at `0x4000F800/824/848/86C` carry `0x01000000/0x81000000/0x02000000/0x82000000`; the rawc pair at `0x4000F88C/F8B4` carries `0x08000000/0x88000000`. String pools confirm the mapping (`:DEF_FW1/:DEF_FW2/:DEF_RAWC/:MB_FW1/:MB_FW2/:MB_RAWC` at `0x4000FC00..FC14`).
- Applying `(desc & 0x07000000) == 0x02000000`: only `0x02000000` and `0x82000000` write `0x82`; `0x01000000, 0x81000000, 0x08000000, 0x88000000` write `0x80`.
- File arm: the fallback at `0x4000F40C` (`subs r4,r0`) takes the fd from `0x4004061C`, whose base is `movne r4,#3` (`0x40040628`) and whose seven `orr` immediates (`0x80/0x40000/0x8/0x80000/0x1/0x40/0x3`) never set bits [26:24] — so the file arm writes `0x80` for any fd, not only fd=3.
- The write is a clear-then-set RMW: helper `0x4006B1A4` (`bic r2,r2,r1; orr r2,r2,r0; strh [r3,#0x54]`, pool `0x10004000`), mask `0x82`. Simulating it: `rmw(0x0102, 0x80) = 0x0180` — value `0x80` forces bit 1 = 0 regardless of the prior low byte. This closes the OR-accumulation alternative.
- Mutants (Failure F107 gate): mask `0x07000000 -> 0x01000000` flips the FW2 class to `0x80`; compare `0x02000000 -> 0x01000000` flips the FW1 class to `0x82`. Both bite.

### (b) The working-boot exclusion — PASS

- My own parse of the F100 text `window_snapshot` (128 words, section heading `--- window_snapshot`): `[hdr+0x14] = 0x31B`, `[hdr+0x1C] = 0xE38400`, `[hdr+0x20] = 0`.
- Op-4 table: `uw(0x4002DF3C) = 0x4002DFE4`, `uw(0x4002DF40) = 0x4002DFEC`; targets are `E594001C` (`ldr r0,[r4,#0x1C]`) and `E5940020` (`ldr r0,[r4,#0x20]`) — sub-codes 12/13. Op-4 context: `0x4002F910 mov r2,#0x200; 0x4002F914 bl memcpy` (verbatim 0x200-byte header copy).
- Size-0 rejection: `0x4000F5F4 cmp r5,#0; 0x4000F5F8 beq 0x4000F5C4`; `0x4000F5C4 ldr r0,[pc,#0x668]` → pool `0x4000FC34` → `0x4009377C` = `file Size is 0`. With `[hdr+0x20] = 0` a FW2-class arm reads size 0 and is rejected; with `[hdr+0x1C] = 0xE38400` a FW1-class arm reads a nonzero, bootable size. The end-to-end size dataflow (record → op-5 slot → op-4 sub-code) is Finding F116's, validated by Finding T-339's report; I re-derived the three local links above.

### (c) The two-case argument — PASS

- T-300 measured `[0x10004054] = 0x0100` (my regex parse, value `0x0100`): bit 1 = 0, bit 7 = 0, bit 8 = 1.
- The card/file arm writes `0x80` (R1), and the RMW forces bit 1 = 0 in that same boot, before the APP gate reads the word. Case (a) (working boot was FW1-class, wrote `0x80`): the card write is identical. Case (b) (working boot somehow wrote `0x82`): the card write is still `0x80`, and the gate reads the card boot's own write, not the normal boot's. Either way the card path writes `0x80` and the measured read is bit 1 = 0 — Finding F115's verdict stands, with its reasoning replaced as the checkpoint states.

### Honesty audit of `scripts/disassembly/checkpoint3_reconciliation.py` — coverage is weaker than the checkpoint implies

Re-run: `checks=32 failed=0`, rc 0 (system `python3 -I`). But its 32 checks do **not** honestly cover all three points by themselves: R2d, S2b4 and S2c2 are `ck(True, ...)` vacuous; R1e tests the script's own `write_for()` against its own hardcoded `expect` dict (the descriptor values, the fd=3 example and the single rawc `0x08000000` are asserted, not read from the bytes — the `:MB_RAWC` `0x88000000` class is never tested); R2/R3/S1 use hardcoded header constants instead of parsing the F100 capture; S1 does not decode the gate at all; S2a asserts the pool word but never computes the `ldr` target at `0x40000788` nor loads the ROM page to show `0x31D8` hangs; S2b asserts the store word but never checks the `mov r2,#1 / mov r3,#0x10000000` setup. The checkpoint's phrase "verified by `checkpoint3_reconciliation.py`, 32/0" therefore overstates that script. Every one of those gaps is closed by the independent decodes in this report and in `tests/checkpoint3-validation.py` (64 checks), so the claims pass; the overstatement is recorded as non-verdict-changing defect N1.

## 3. Claim 2 — S1 and S2 (section 3.3): PASS (scoped)

### S1, the header dependency — PASS

- Verifier `0x40000340 bl 0x4000081C` (branch arithmetic: `0x40000340+8+(0x135<<2) = 0x4000081C`).
- Gate `0x4000081C`: `mov r3,#0x3F000000` (`E3A0343F`), `tst r0,#2` (`E3100002`), `ldr r2,[r3,#0xC]`, `ldr{ne,eq} r0,[r3,#0x18/#0x14]`, `ldr{ne,eq} r1,[r3,#0x20/#0x1C]` — encodings `E593200C/15930018/05930014/15931020/0593101C`, all checked word-for-word.
- Gate input helper `0x400007F4`: `ldr r3,[pc,#4]` → pool `0x40000800 = 0x10004000`; `ldrh r0,[r3,#0x54]` — i.e. `[0x10004054]`, bit 1 selects the field pair.
- Accept/bail: bit 1 = 0 arm gives `AD4 = (0xE38400+0x1FF)>>9 = 0x71C2 != 0`. The verifier at `0x40000344` (`ldr r1,[r6,#4]; cmp #0; 0x4000034C beq 0x40000768`) bails to the message/hang arm when the stored size word is 0 — a zero header field gives `AD4 = 0`. Corrupt (nonzero but wrong) fields fail the later checksum compare in the same verifier. Base mutant: shifting the header base by `+0x20` reads the captured `+0x3C = 0`, giving `AD4 = 0` (accept flips to bail) — the mutant bites.
- Scope, as the checkpoint states: the on-flash header is unheld; card recovery assumes it is intact. The captured header is the only held instance.

### S2, the coverage boundary — PASS (scoped to the held images)

- Verifier failure arms: `0x40000768 mov r3,#2`, `0x40000778 ldr r2,[pc,#0x6C]`, `0x40000780` loads the print function `0x2700` (ROM printf), `0x40000788 ldr r3,[pc,#0x60]` → pool `0x400007F0 = 0x31D8` (my own `ldr`-target arithmetic: `0x40000788+8+0x60 = 0x400007F0`). The ROM page at `0x31D8` is `push {r3,lr}; ldr r0,[pc,#8] (\-> "Entering SP-Boot"); bl 0x2DF8; b 0x31E4` — a key-wait hang loop, not a reset.
- Reset-request sites: a word census of `E583203C` over the whole APP slice finds 35 matches; exactly three carry the preceding `mov r2,#1; mov r3,#0x10000000` pair — `0x400005C8, 0x4000F28C, 0x4000F358`, as checkpointed. `0x4000F290` and `0x4000F35C` are `b .`. Base mutant (`mov r3,#0x10000000 -> #0x10000010` at `0x400005C4`) drops the census 3 → 2. No literal word `0x1000003C` exists anywhere in the APP slice, so the base+offset form is the only held form.
- No held route back to the card path: a direct-edge scan of the whole APP slice finds **zero** `BL/B` to `0x4000F270/0x40001048/0x4000FC70/0x400172AC` (the card-path VAs). Blind spots stated: indirect `BLX`, computed pointers, and runtime-installed code are outside a direct-edge scan; the boot-armed watchdog route is graded PROVISIONAL in the checkpoint (Finding F69) and is not re-derived here. Within those stated bounds, no held route returns a post-handoff APP failure to the card path — the stop condition did not trigger.
- No first-stage retry: the six-record loop at `0x400008AC` increments `r5` (`0x40000980 add r5,#1; 0x40000984 cmp #6; 0x40000988 bne 0x400008AC`) and moves forward only; the `FW boot error` print (`0x4000108C ldr` → pool `0x40001148` → `0x4008F0F3`) is followed by `0x400010E8 pop {r4-r8,sb,sl,fp,pc}` — a return, not a loop to `0x4000F270`.

## 4. Claim 3 — section 6 SHA/path table: PASS

Every path exists, every size matches, every SHA-256 matches (full values; the checkpoint truncates the two raw captures, whose prefixes `b7f95e66…/6a3be980…` also match):

| File | Size | SHA-256 |
|---|---|---|
| `scripts/disassembly/t323_pa0_tail_probe.py` | — | `e42e449906b1cc1ec2eeca6e12bfa2178906c823d5e6b22e78e1fab5bc4da13b` |
| `scripts/disassembly/t326_pa0_tail_gates2.py` | — | `db6012a7ff69d8ae150221b4a88569e63beaa8a7075d12df3b1798da44931d9f` |
| `tools/h12/sidc-payload.py` | — | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| m4c2 (builder `t326_m4c2_image.py`, dual-encoded) | 420 B / 105 words | `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db` |
| m4c, broken (tool constants, AST-derived) | 428 B / 107 words | `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72` |
| APP slice | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| UPD slice | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| Round-1 capture | 1,383 | `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` |
| Low readback `[0x160,0x5000)` | 20,128 | `cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf` |
| Hi readback `[0x5000,0x10000)` | 45,056 | `94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e` |
| Composed PA-0 page | 65,536 | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| COLDDATA backup | 1,024 | `9657f8000efe79d4566f4060b142a4f8265cd6e0ee6959c3d37e7c997fbaf036` |
| Raw low capture `t326-pa0-tail-2026-12-05.txt` | 82,339 | `b7f95e66b1f4da9aa7fb333e85b7be26c0e1d460f7fbacab2f7edfb039985832` |
| Raw hi capture `t326-pa0-tail-hi-2026-12-05.txt` | 181,435 | `6a3be980fd1df11be6c086a53c3992a2039be5d8a462611c6faf8ec6f97387cd` |

Driver state claims also hold: `SESSION_APPROVED = False` at `t323_pa0_tail_probe.py:124`, `--run` refuses with rc 2 while false; the gates file re-runs `GATE: PASS -- 239 checks, 0 FAIL` against the pinned driver (`db6012a7…`). The m4c2 builder re-runs `SELFCHECK: 21/21`, image sha `80f4f0ac…`.

## 5. Claim 4 — section-3 citations: PASS

Every section-3 chunk (6 chunks under `### 3.`) carries at least one grade word and at least one link token (checked structurally in the suite, and read in full). Spot-checks:

- **Finding F111/Finding F112** (PA-0 low window, services): `research/disassembly/T-330-bootrom-decode.md` (XHF-556) + `research/validation/T-333.md` (XHF-559). **Finding F113/Finding F114** (hi window, single-medium dispatch): `research/disassembly/T-334-full-page-decode.md` (XHF-562) + `research/validation/T-335.md`. The strap-block overstatement correction is recorded in commit `c017d5b`.
- **Finding F115 (XHF-568)**: read-only Linear read confirms the issue title (PROVISIONAL leaning PASS, APP linked at `0x40000000`, gate on bit 1). Local chain: T-336 (XHF-565) + `research/validation/T-338.md`. **Finding F116 (XHF-570)**: read-only Linear read confirms the title (bit 8 = second-copy permission, record-name FW1/FW2 decision). Local chain: T-337 (XHF-566) + `research/validation/T-339.md` (XHF-569).
- **T-119/T-122 (update path)**: my own byte decodes — FW1 guard `ldr r5,[r4,#0x1C]; cmp #0; beq 0x40018B2C; bl 0x400176CC at 0x40018B10`; FW2 guard `ldr r5,[r4,#0x234]; cmp #1; bne 0x40018B7C; bl 0x400176CC at 0x40018B60`; the FW1 worker address precedes the FW2 guard load, so a later failure leaves the earlier write in place (no rollback). No crypto: the held images' traced "verify" sites resolve to the additive sum / magic / read-back compare (T-119 section 5 table, T-122 validation); the backup stage precedes both (the `IBACKUP` string is held in the UPD at a VA below the FW1 worker). Section 3.4's statement is accurate for the held images with its stated UNKNOWN for anything outside UPD/APP.
- **H12 paragraph**: op `0x1027` (`OP_RDWR = 0x1027` in the pinned tool), window base `0x40E4DF02` (T-216), payload `0x40E4E900`, trigger `0x1008`, `EnablePTPAP.txt` — all present in `research/runbooks/h12-live-session-log.md` (S1–S68) and the tool. Live proof is the runbook's, not re-executed here (nothing live was authorized). The window end-exclusive `0x40E5DF11` in the checkpoint agrees with `0x40E4DF02 + 0xFFFF + 16` arithmetic.
- **Two bit-8 registers**: `[0x10000058]` bit 8 — page words `0x0E1C = E2056C01` (`and r6,r5,#0x100`), `0x0E2C = E3560000`, `0x0E34 beq 0x0E4C`. `[0x10004054]` bit 8 (Finding F106's word) — `bl 0x25D0; tst r0,#0x100 (E3100C01)` at `0x0D1C/0x1060/0x11BC/0x12E4`, all in the composed page.
- **ROM identity / T-321**: page `[0x4B8,0x4D4)` is exactly `SPCA6500V13 \0 ROM CODE AB CD BE EF 00 00 00`; T-321's `machine_desc` name is `"SPCA6500"` — the SoC token matches (the checkpoint's "matching" is the token, not the full string; accurate as written).
- **Section 3.5 table**: all four rows carry a grade and a task link (T-336/T-338, T-308/T-309, T-334/T-335, T-119). **Section 3.6**: both bit-8 bullets and the FW1/FW2 bullet carry grades (CONFIRMED / CONFIRMED-static / PROVISIONAL-UNKNOWN) and links (Finding F106, Finding F116, Finding F104).

## 6. Claim 5 — section-5 corrections ledger: PASS

All 8 rows name the wrong claim, its replacement, and a record (checked structurally and read in full): X113 m4c zeros; the remapped-ROM theory; the link-address phrase; the PoU/PoC twin intent; the T-334 strap-block overstatement; the B1 2%-scan; the bit-1 read-back argument; today's Finding F115 reconciliation.

Re-run: `.venv/bin/python3 -I scripts/disassembly/t334_full_page_decode.py` → `RESULT PASS (78 checks, 0 failed)`, rc 0; `Q3.2` (exhaustive offset scan, FIXED) and `Q3.2b` (planted `+0xB4/-0xB4` control) both PASS. Commit `c017d5b` exists and its message records the dated fix. My suite independently re-scans the page (imm-form stores, `[0,0xD000)`, none in `[0xB0,0xC8]`) with a planted `±0xB4` control that bites. The t334 re-run left `T-334-page-composition.json` and the composed page byte-identical (hashes unchanged, `git status` clean of new modifications).

## 7. Claim 6 — section-7 standing rules vs AGENTS.md: PASS

Each of the 10 rules traces to an operative AGENTS.md rule with no softening: the `.brn` rule (broader in the checkpoint — `firmware*` as well as `.brn` — and paired with the fail-closed pre-flight guard), live rounds on the owner's explicit go plus the day-of card-state attestation, ops `0x1021–0x1026` never sent, window offsets `[0x000,0x400)` never written, `firmware/original/` immutability, bytes out of git, the legacy playground prohibition with the calibration exception as the sole allowance, the blind auditor's isolation (the checkpoint is stricter — no REA as well as no Linear — which is not a softening), the Image Capture/`icdd` exclusivity, and no opening the camera / UART parked. The section closes by deferring to AGENTS.md for the full rule set, so rules not restated there (extraction approval, untrusted-content handling) are not presented as repealed. No omission that softens an operative rule was found.

## 8. Defects

### Verdict-changing defects: none.

### Non-verdict-changing defects

- **N1 (script coverage, section 2 above).** `checkpoint3_reconciliation.py` contains vacuous (`ck(True)`) and self-referential checks; the checkpoint's "verified by …, 32/0" overstates it. The claims themselves pass on independent bytes. Suggested fix (lead's call, not this validation): either downgrade the attribution to "32 checks, 0 failed (premises pinned; closures in the report)" or replace the vacuous checks with the decodes in `tests/checkpoint3-validation.py`.
- **N2 (section 3.2, code-word attribution).** "the hi union `[0x5000,0x10000)` (Finding F113) — 11,361+4,990 code words" misattributes: 11,361 is the validator's total traversed count (T-335, over the page), 4,990 is the low window's non-zero count (T-330); the hi window holds only 11,264 words total, so 11,361 cannot be hi-only. Presentation only; the ROM claims are separately supported.
- **N3 (section 6.5, ID series).** "Failures use `X` from X112 on (X113 the first)" contradicts AGENTS.md ("the next Failure is X112") and the T-320 commit record ("the FIRST X-SERIES RECORD, X112"). X113 is the m4c Failure (XHF-550); X112 exists as the first X-series record. The parenthetical should be deleted or X112 explained.
- **N4 (section 3.4, ID series).** "the F108 narrowing" is a bare pre-X Failure reference; the operative rule requires "Failure F108". (Short forms for Findings are used inconsistently — e.g. "The F112 dated correction" — but those numbers are unambiguous.)
- **N5 (section 3.4, simplification).** The write-order statement omits T-119's retry: the whole stage block can re-run up to three times (the backup stage is skipped on retry; partial writes can be rewritten). "No rollback" remains true — retry rewrites, it does not roll back — so the claim is incomplete, not wrong.
- **N6 (section 3.3, link completeness).** The watchdog route cites only "(Finding F69)" without its Linear ID (XHF-328). Grade (PROVISIONAL) is present; the link is name-only.

## 9. Reproducible artifacts

- `tests/checkpoint3-validation.py` — SHA-256 `1a8f74c565048b2d69eb579f3fe0ab0d368903bfe9d4b6caa1a14ac0200acdb2`; 64 checks, 0 failed, rc 0; two consecutive runs byte-identical, output SHA-256 `a66b3b4ccc15c95c781db0cdb849a5a8420ed773520a1a614ddb74a51411e994`; fail-closed rc 2 demonstrated on a tampered copy (GATE: SHA … rc 2).
- Commands:
  - `python3 -I tests/checkpoint3-validation.py`
  - `python3 -I scripts/disassembly/checkpoint3_reconciliation.py` → 32/0
  - `.venv/bin/python3 -I scripts/disassembly/t334_full_page_decode.py` → 78/0 (Q3.2/Q3.2b green)
  - `python3 -I scripts/disassembly/t326_pa0_tail_gates2.py` → 239/0
  - `python3 -I scripts/disassembly/t326_m4c2_image.py` → 21/21, image `80f4f0ac…`
- This report: `research/validation/checkpoint3-validation.md`. No other file was written; `git status` shows only the pre-existing checkpoint-3 untracked file, the pre-existing checkpoint-2 modification, and these two deliverables. Nothing was committed.

## 10. Limitations

No live work, no REA (own decoders + manual capstone cross-checks only). The S2 negative is scoped to direct edges in the held APP slice plus the three base+offset reset sites; indirect calls, computed pointers, runtime-installed code, and the provisional watchdog route are stated blind spots, exactly as the checkpoint scopes them. The update-path backup stage and the H12 live chain rest on T-119/T-122 and the S1–S68 runbook respectively (spot-checked, not re-executed). The working-boot premise "the captured header is the boot-time header" remains PROVISIONAL as both the checkpoint and Finding F116 state; the two-case argument is constructed to survive either reading.

**One line for the owner:** the checkpoint is fit to commit — every load-bearing claim reproduces from the pinned bytes, and the only defects are prose-level (a script that over-claims its coverage, an X112 parenthetical, and a bare Failure F108 reference) that do not change any verdict.
