# Final plan-critic confirmation — V1+V3 proving-session plan @ `f4d2e13505ff085bee0f640bc861cf106845087f`

**Reviewed (final candidate):** `research/plans/2026-12-31-v1v3-proving-session-plan.md` @ `f4d2e13505ff085bee0f640bc861cf106845087f` — 465 lines; blob SHA-256 `0cb09a0c2fd5c1fdb5efc0cc205febefbbef8d40933e4a4e5b0af81069934f8f`; working file identical; `origin/main` == this commit; working tree clean.
**Superseded:** `70dd8a7e5d1cbfdb4bca2a92c3edd97ef2052b77` is **not** a go target — its replacement slice clipped the `## 12.` heading/table header and left orphan rows. `f4d2e13` was rebuilt from the `a915e4c` blob with exact-string edits and verified directly below.
**Prior reviews (immutable):** Rev 1 critique @ `085ac176976fb1e1e8de71edb0da67b1ce5743e5` (EDITS REQUIRED, E1–E3 + N1–N10); conversion review @ `30a0eff9fcf94b721026c4afb8552f396a453c20` (E1–E3/N1–N10 closed; R1–R2 narrow).
**Task:** T-484 / XHF-736. Offline, read-only except this file; no Linear writes; no camera/card/USB/flash/wrapper commands.

**Verdict: CONVERTED READY — plan commit `f4d2e13505ff085bee0f640bc861cf106845087f` is the final candidate for the owner's Tier-3 go.**

---

## 1. Diff `a915e4c..f4d2e13` — exactly the authorized R1/R2/polish edits

`git diff a915e4c6295a423ba69b9b3e3056bfef8d776fa6..f4d2e13505ff085bee0f640bc861cf106845087f -- research/plans/2026-12-31-v1v3-proving-session-plan.md` is **18 insertions / 10 deletions** and contains only:

1. **Status line (l.3):** stale "not yet ready for owner go" sentence removed; one hardware/card HOLD remains (until the owner's explicit go on final commit + pins + day-of attestation), plus the separate Tier-3 camera/SD/flash HOLD; dispositions point to §12.
2. **Top scope item 4 (l.18):** successful §9.2 `j 0x40000200` boot → §9.2 Step 5 stock menu revert from Card B (pinned stock `3c1c6629…`, same sequence as B2–B5 / Dec-30 live).
3. **§8 (l.254):** R1 fix — accepted `NewVer.rev` **≥ 1** (i.e. **1–6 and ≥7**; stock accepted only ≥7; V3 newly accepts 1–6, including stock revert `rev=6`); `rev 0` refuses via `bls`; `major ≤ 1` refuses; `major ≥ 3` and (`major == 2`, `minor != 0`) already OK on stock. Parentheses balanced (8/8).
4. **§9.1 (l.271):** N7 editorial tag removed; exact summed-range label retained.
5. **§9.2 (l.306):** E2 editorial tag replaced by "single unambiguous field for this unit".
6. **§9.2 Step 5 (l.330):** failure sentence now cites §6 `R-MID` (15-min continuous no-progress; never power off merely because slow); wording distinguishes checksum-clean content verification from V3 execution proof.
7. **§11 (ll.419–420):** `TBD — filled` placeholder replaced by one pointer to §12 (links both critique commits).
8. **§12 N10 row (l.439):** accepted rev range corrected to **`≥1` / `1–6` newly vs stock's `≥7`** (`rev 0` still refuses).
9. **§12 self-check (l.455):** exact preflight result recorded.
10. **§12.1 (ll.457–465):** written R1/R2/optional-notes 1–4 dispositions plus the "no pins ... changed" paragraph.

No other lines changed. Independent checks:

- **§2 pins:** 26 full-length pins identical to `a915e4c`; all 64-hex strings in the file are an identical set (25 unique).
- **Camera command lines:** 11/11 identical (`w l`, `j 0x`, `r h`, …).
- **Fenced blocks:** 5/5 identical — no pin block or camera sequence changed.
- No address, payload/driver byte, image hash, or operation-order change.

## 2. Structural cleanliness at `f4d2e13`

- Exactly **one** `## 12.` heading (l.421) and **one** `### 12.1` (l.457).
- **E1–E3** rows (ll.427–429) and **N1–N10** rows (ll.430–439): each appears **exactly once**; no orphan duplicate tail.
- **R1/R2/optional-notes** disposition rows (ll.461–463): each once.
- `TBD — filled` absent; `not yet ready for owner go` absent; `1–5 and ≥7` and `§11 end` occur **only** as quoted old text inside the §12.1 R1/R2 disposition rows.
- All **10/10** contiguous Markdown table blocks have a header row, a valid separator row, and uniform column count — no malformed tables.
- The §12 heading, critique-file link, and `| Item | Disposition | Exact fix applied in this Rev 2 plan |` header are intact and precede the E/N table.

## 3. Pins, preflight, and conversion status unchanged

- `python3 -B scripts/patches/t482_session_preflight.py` → exit 0, final line **`SUMMARY: 25 PASS, 0 FAIL`**; script SHA-256 still `691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d`.
- Signed image pin `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` (§2.1 l.46), wrapper pin `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` (§2.2 l.68), and stock revert pin `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (§2.1 l.48) are present and unchanged.
- E1–E3 and N1–N10 remain closed as verified in `30a0eff9`; R1–R2 are now fixed with no new contradiction. No finding or limitation from the prior reviews is reopened.

## 4. Go package conditions (no plan edit required)

The owner's go must name **this exact plan commit `f4d2e13505ff085bee0f640bc861cf106845087f`** — not `a915e4c`, not `70dd8a7` — plus signed image `579872bb…` and wrapper `93afa3ba…`, with the day-of card-state attestation and the owner at the camera. The go summary should state that the conditional §9.2 rescue includes the §9.2 Step 5 stock menu revert from Card B (`3c1c6629…`), inside the already-reviewed conditional scope.

**Non-blocking briefing note:** if the §9.2 rescue is entered before Phase B (the installed candidate never reached UI), the Step 5 menu update's own `2.00 -> 2.00` confirm reach is the first in-sitting V3-execution observation. The plan's STOP-on-refusal rule already covers that case; no plan change is needed.

## 5. Could not check

Live camera/UART behavior beyond the Dec-30 live record and the offline T-483/T-485/addendum evidence; electrical/wiring re-verification, NAND program bodies, real descriptor selection, dynamic split, and ThreadX↔Linux IPC remain unverified offline (as the plan states). No Linear writes; no live/USB commands.

---

*Final confirmation — plan-critic, fresh context, offline read-only. Original Rev 1 and Rev 2 critique files remain immutable; only this file was added. Verdict: **CONVERTED READY** for plan commit `f4d2e13505ff085bee0f640bc861cf106845087f`.*
