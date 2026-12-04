# T-305 — Negatives inventory (tooling audit item C), 2026-12-04

**Owner direction (2026-12-04):** list every "no writer / no caller / absent / never" claim that a **current** conclusion depends on. For each one, record the scanner, its scope, its known blind spots, and whether a planted positive control exists and demonstrably bites. Where no control exists, add one and run it. Flag any negative that fails its new control.

**Division of labour:**

- **The lead** built the inventory below (§1). The source is the feasibility map `research/checkpoints/2026-12-04-feasibility-map.md` §§1, 3, 4, 5 and 8(c), cross-checked against the cited reports.
- **The independent validator** owns §2 onward. For each row it fills in the scanner, scope, blind spots and control status from the actual scripts, adds a control where none exists, runs it, and writes the result. Its tests live at `tests/t305-*`.

**Scope note.** LIVE exhaustive enumerations, such as the complete L1/L2 dumps, are included: their "negative" is a parser's completeness over a captured dump, and that parser can be wrong too. Item D (T-306) covers the H12 drivers' own "never sends 0x1021–0x1026" negatives, so they are not repeated here.

## 1. The inventory (lead)

| # | Negative (as currently claimed) | Current conclusion that depends on it | Grade / basis | Source report → validation → test |
|---|---|---|---|---|
| N1 | The first stage's decision function `0x400009C4` never retries a failed record and **never tries `:DEF_FW1`** automatically. The only `:DEF_FW1` literal references are the token table and three BootInfo string compares. | H13 selection map (F104); the `:DEF_FW1`/`:DEF_FW2` PROVISIONAL | CONFIRMED, STATIC+VALIDATED | `research/disassembly/T-297-r-boot-selection.md` (T297-4) → `research/validation/T-297.md` → `tests/t297-validation.py` |
| N2 | **Exactly one** automatic volatile, APP-independent route exists in the held first stage: a non-`.brn` file at a strap-supplied card name. This is exhaustive over the first stage's boot routes. | H13 #1; the feasibility summary | CONFIRMED, STATIC+VALIDATED | T-297 → T-297 validation |
| N3 | The media dispatch has **no conditional after the boot attempt**: all four arms `b 0x40000D04`, and there is **no backward branch** in `[0x40000C70, 0x40000D10)`. | H13 #3 reachability (F105) | CONFIRMED, STATIC+VALIDATED | `research/disassembly/T-302-b-brn-recovery.md` (B1) → `research/validation/T-302.md` (V1) → `tests/t302-validation.py` |
| N4 | A bad NAND RSV header reaches the card path **without any boot attempt**: the automatic-boot `blx` lies in the skipped interval. | H13 #3; the interrupted-ISP asymmetry (#6) | CONFIRMED, STATIC+VALIDATED | T-302 B1 → V3 (validator defect D3 retained) |
| N5 | **No signature, MAC or hash consumer** on the ISP path. Evidence: the pool census, both the filtered and the unfiltered 189-value form, contains no APP crypto entry. | H13 #4 accepted format; the risk statement that any valid container is accepted | CONFIRMED, STATIC+VALIDATED | T-302 B2 (C22) → V2 (the analyst's C22 is vacuous; the validator's unfiltered census carries it) |
| N6 | A rejected container **returns before any write-shaped call** and lands in the reboot block. | H13 #4 | CONFIRMED, STATIC+VALIDATED | T-302 B2 → V2/V4 |
| N7 | **No ISP write is sourced from the loader region `[0x200, 0xA2C00)`**: 4 ISP ranges × 4 constants gave zero hits, plus the validator's pool-value and imm12 scans (one classified LDR-offset hit at `0x40016A28`). The ISP never rewrites the first stage. | H13 #5/#6: the recovery agent cannot destroy the recovery path | CONFIRMED, STATIC+VALIDATED | T-302 B3 (E13) → V5/V6 |
| N8 | `0x400874E8` shows **no reset sequence** (no self-branch); a crash inside the running APP has **no fall-through**. | H13's one exception ("needs a reset, UNKNOWN") | Scoped UNKNOWN | T-302 U5 → V8/V9 (the omitted `bl 0x4006A064` at `0x40087524` pinned) |
| N9 | Bit 8 of `0x10004054` has **no consumer** among the 55 accessor sites (29 APP, 26 UPD) and **no held writer**; the never-read set is `{8,11,12,13,14,15}`. | F106: the bit's meaning is UNKNOWN, with its producer outside the held images | CONFIRMED (corrected form), STATIC+VALIDATED | `research/disassembly/T-301-a-bit8-decode.md` → `research/validation/T-301.md` → `tests/t301-validation.py` (184/0; 18 controls; Failure F106 records the MOVW-as-TST defect) |
| N10 | The write twin `0x40057DDC` is **unreferenced** in both slices: 0 B/BL/BLX of any condition, 0 aligned literals `0x40057DDC`/`0x40057DDD`. | F106 "no held writer" | CONFIRMED, STATIC+VALIDATED | T-301 (b) → T-301 validation W3 |
| N11 | The 44-byte PA-0 vector sequence (and so its installer) is **absent from every held input**: APP, UPD, zImage, decompressed Image, SquashFS, and the whole container. | F102 / §7: the boot ROM is unheld; static work on the held set is exhausted | PASS (absence, scoped) | `research/disassembly/T-296-e-early-pa0.md` (T296-2) → `tests/t296-early-pa0.py` (no separate validation report found; the validator should confirm) |
| N12 | **No RAM-resident copy** of the `0x1000`-byte RawCBoot record area exists. | §7: a record dump needs the APP's NAND driver, a new risk class (ON HOLD) | PASS | `research/disassembly/T-299-strap-block.md` (T299-9) → `research/validation/T-299.md` → `tests/t299-validation.py` |
| N13 | The live L1 map has **no PA-0 mapping and nothing below `L1[0x10]`**; L2 at `0x3F006400` has **zero entries mapping a PA outside `0x3F000000..0x3F010000`**. | F99/F101: PA 0 / the boot ROM is not reachable through the runtime TTBR0 map | CONFIRMED, LIVE (complete dumps) | F99 (S38/S40), F101 (S42); captures under `research/captures/`. The parser is the only "scanner" here. |
| N14 | The 0x1025 trigger's side effects are an **inventory**: the COLDDATA save plus the UI-defaults/RTC resets, with "no other callee touches REC", "nothing writes the record after the save", and "no other caller of `ResetUIDefaultSetting`" (one direct BL, zero pointer words). | Summary: "the ONE persistent side effect of the whole live program" | PASS (static) + live consistency | `research/disassembly/T-232-language-incident.md` (§(ii), line 226), T-237 N2 |
| N15 | "The default name can **never** be volatile automatically": with a blank strap name, `D:\firmware.brn` routes to the card ISP, "never to the volatile branch". | F104/F105, the AGENTS.md `.brn` rule mechanism | **FALSIFIED** by T-304 (sealed `e8fc93a`), lead-reproduced (`7b70714`) → Failure F107 (XHF-521) | `research/validation/T-297.md` lines 106–121. The validator's task: identify why no control caught it (what the T-297 validation's scanner actually tested), and write the control that would have bitten. |

**Rules applied by the lead when choosing rows.** The rows are the negatives a current headline conclusion stands on. Negatives that only motivated work and that no current claim rests on are excluded, for example "no indexed caller" observations used as caution.

The superseded negative "no writer of `0x10001300`" (Failure F104) is excluded as a negative. It is now a positive with a scoped UNKNOWN. It remains the motivating example: the validator should confirm that the corrected claim no longer contains a negative.

## 2. Validator section

*(Owned by the independent validator from here on. For each N1–N14 the validator records:*

- *the scanner, by path and function;*
- *its scope: images and ranges, `[start, end)`;*
- *the search method, and whether it survives pool indirection, MOVW/MOVT construction, computed addresses, table dispatch, Thumb, and external stages;*
- *whether a planted positive control exists and bites, with the test name and output;*
- *for any row without a control, the new control in `tests/t305-*`, run, and its result;*
- *the verdict: HOLDS / HOLDS-SCOPED / FAIL.)*

### 2.0 Method, inputs and run record (validator)

- **Inputs, re-hashed by every script (fail closed, exit 2):** UPD `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` `4bdcdb06…4048976` (666,112 B); APP `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` `80350bd2…f1d923` (14,910,464 B). Further inputs are pinned where they are used: squashfs `8c8602a0…4b113`, `l1-map-complete.json` `a3a49196…a4aae`, `b2p-window-tables-2026-12-02.txt` `f444c16e…45bdb` (the `.bin` `64e29f26…3170` is gitignored, so it is only cross-checked when it is present).
- **Mapping:** `VA = 0x40000000 + slice offset` (PROVISIONAL, inherited). A32 little-endian. Every range is end-exclusive.
- **How the original scanners are re-run.** Where possible, the ORIGINAL scanner is imported and run unchanged on an in-memory planted copy. `tests/t305-common.py` supplies `MemSlice`/`T302Slice` stand-ins and swaps only the module's slice globals or its `xhalf.load_slice`. The originals re-run this way are `t297-validation.py` (`main()`, `lit_refs`), `t302-validation.py` (`check_v1/v4/v5/v8`), `t301-validation.py` (`v_census`, `v_direct`, `v_all_targets`, `v_indirect`, `v_aligned`, `v_controls`), `t296-early-pa0.py` (subprocess plus `find_all`/`shape_hits`) and `scripts/disassembly/t285_annotate.py` (`build()`, with `load_map` swapped). Nothing under `firmware/` was written, and every mutant exists only in memory.
- **The own tools are a second method, not a copy.** They decode with capstone 5.0.7 and add their own censuses: aligned literal, MOVW→MOVT pairing, ADR, any-condition B/BL/BLX(imm) and LDR-literal. Two of them are new: a tiny A32 interpreter, `Emu`, for N15, and a recursive-descent CFG for N6 and N14. The interpreter raises on any instruction it does not model.
- **Run:** `python3 -I tests/t305-<row>-*.py` for each file. All 11 exit 0, 141 checks in total and 0 failed. Two consecutive runs gave byte-identical output for all 11. The scripts set `sys.dont_write_bytecode`. The bytecode caches that the first runs left beside the imported originals (`tests/__pycache__/t29x/t30x/t305`, `scripts/disassembly/__pycache__/t285_annotate`) were removed.
- **Existing suites re-run unchanged, all rc 0:** `t297-validation` 119/0, `t302-validation` 308/0, `t301-validation` 184/0, `t296-early-pa0` 66/0, `t299-validation` 79/0.

### 2.1 Verdict table

| # | Scanner (as established) | Planted control before T-305? | T-305 control: bites? | Verdict |
|---|---|---|---|---|
| N1 | `t297-validation.py` `lit_refs` (DE.fw1refs), aligned-word equality over the whole UPD; "no retry" rests on fixed-site words (F1–F14; t302 V1c) | none (the analyst's R6.a was vacuous) | yes for literals; MOVW/MOVT and ADR are blind in the original; the own scans bite | **HOLDS-SCOPED** |
| N2 | `t297-validation.py` CLAIM C, fixed-site branch-target words C1–C16; no data-flow scanner | none | the N15 emulation (below) | **FAIL** |
| N3 | `t302-validation.py` `check_v1` V1a/V1b | none | yes (P1 backward B, P2 conditional arm); `pop {pc}` is blind in V1b but caught by the own scan | **HOLDS** |
| N4 | `t302-validation.py` `check_v1` V1d (fixed sites) | none | yes (P4 retarget); own path trace | **HOLDS** (scoped to the `0x4001BE44` blx) |
| N5 | `t302-validation.py` `check_v4` pool census against APP-image VAs | a predicate control only (Rn mutation) | the APP-VA plant bites; a **UPD-native MD5 constant is BLIND** (the check is vacuous for the claim); the own algorithm-constant scanner bites | **HOLDS-SCOPED** (on the new evidence) |
| N6 | `t302-validation.py` V2, a direct-BL census over `[0x4001831C,0x40018420)` (checksum guard only) | none | the own CFG plus op attribution bites on a synthetic plant | **FAIL** as worded / HOLDS-SCOPED for 3 engine reject classes |
| N7 | `t302-validation.py` `check_v5` (whole-word, pool-value, `imm12==0x200`) | none | the pool plant bites; **a DP immediate `#0x200` and MOVW/MOVT are BLIND** (validator defect); the own widened scan bites | **HOLDS-SCOPED** |
| N8 | `t302-validation.py` `check_v8` | none | yes (loop-to-entry, `b .`, `bne .`); an MMIO reset store is blind by nature | **HOLDS-SCOPED** (as the scoped UNKNOWN it is) |
| N9 | `t301-validation.py` taint engine (consumers) plus `v_census` (writers) | 18 consumer controls, all biting | consumers: 18/18 re-run; writers: 5 forms bite; **the canonical MOVW→MOVT base is BLIND (a `v_resolve` defect)**, covered by a widened scan | **HOLDS-SCOPED** |
| N10 | `t301-validation.py` W3: `v_direct`, `v_all_targets`, `v_indirect`, `v_aligned`, mov16 lo-half | none | yes (bl, bne, ldr+blx, literal, movw); ADR is blind in the original, and the own ADR scan bites | **HOLDS-SCOPED** |
| N11 | `t296-early-pa0.py` `find_all`/`shape_hits` | yes, 4 (planted hit, mutation miss, broken prologue, target table), re-run and biting | the compressed squashfs and a scattered-literal installer are blind in the original; the own inflate and cluster scans bite | **HOLDS-SCOPED** (the "and so its installer" clause is not supported) |
| N12 | none: a manual fixed-site trace (t299 VF.a–e) | n/a | a new caller census that bites (6 callers; T-299 traced 3) | **HOLDS-SCOPED** (code-level) / **NOT TESTABLE OFFLINE** (physical residency) |
| N13 | L1: `t285_annotate.py` `build()`; L2: **no committed parser** | none | t285 bites on 5/5 PA-0 plants; the own L1+L2 decoders bite | **HOLDS** (with the completeness dependency stated) |
| N14 | (c) and (a): prose only; `t232_language_incident.py` implements neither the caller census nor the callee REC check | none | the own census, closure and store scan all bite | **HOLDS-SCOPED** |
| N15 | `t297-validation.py` CLAIM C (C1–C16) | none | **the original is insensitive** (it passes identically on a fixed-offset mutant); the emulation control bites | **FAIL** (F107 confirmed; calibration) |

### 2.2 Per-row records

**N15 — calibration (what T-297 actually tested).** The T-297 CLAIM-C checks (`tests/t297-validation.py` lines 236–282) are **fixed-site word and branch-target equalities**. Examples: C7 `beq 0x40000F50`, C8 `beq 0x40000FDC`, C11/C12 the `.brn` byte compares' `bne` targets, and C13/C14 the two exits. None of them models the **effective address** of the four `ldrb r3,[r4,#-0xd..-0xa]` at `0x4000100C..0x40001030`, where `r4 = sp+0x28 + name_len` (`0x40001008 add r4,r3,r4`). The prose "the buffer therefore remains `D:\firmware.brn` → `.brn` → ISP" silently assumed a fixed `buffer+11` test position. **The control that bites** is `tests/t305-n15-brn-compare.py`. It executes UPD `[0x40000F0C → exits]` with a capstone-driven interpreter, given the strap bytes at `0x100040B9/0x100040C1`:
- Blank strap → exit `0x4000107C` → `bl 0x4000F270(path,0)`, the volatile loader. `name_len=0`, so the compare reads `"firm"`.
- `UPDATE`+blank ext → `D:\UPDATE.brn` → `0x4000103C` (ISP).
- `ABCDEFGH`+`bin` → volatile.
- `ABCDEFGH`+`brn` → ISP.
- `X`+blank → ISP.
- File absent → `0x40001094`, the reboot block.

On a **planted mutant** with the compare base made fixed (`0x40001008 := add r4,r3,#8`, the model T-297 assumed), the blank-strap case goes to the ISP. The control therefore discriminates the two models. The **original T-297 `main()`**, re-invoked on the original bytes and on that mutant, gives **identical CLAIM-C results (16/16 PASS on both)**; only the hash pin `I1` differs. The T-297 scanner could not have caught F107. **Defect class:** control-flow edges were validated, and the data addressing that selects an edge was not. Rows N2 (same code) and N6 (path feasibility) share the class.

**N1.**
- **Scanner and scope:** `lit_refs(upd, 0x4009372B)` over the whole UPD `[0x40000000,0x400A2C00)`, aligned words, with an exact list `[0x4000FC00, 0x4001BE64, 0x4001D010, 0x4001DBE0]`. "Never retries" is fixed-site words: the chain's `bl 0x4000F270` at `0x4000097C` is followed by `add r5,r5,#1` with no `cmp r0`; also t302 V1c.
- **Blind spots:** MOVW/MOVT, ADR, any-alignment literals, token-table indirection (`0x4000F270` maps names through the table at `0x4000FBE8`), and the content of the six automatically read `RawCBoot` records. Those records are unheld. Their name is used as an open path (`0x4000F5B8`), with `:NO_BOOT` the only special case.
- **Control (`t305-n01-deffw1-refs.py`):** P1, a planted aligned literal, makes `lit_refs` bite. P2, a planted MOVW/MOVT, and P3, a planted ADR, are **blind** in `lit_refs`, and the own scans bite on both. (One validator-side slip: my first P2 plant mis-encoded the MOVW imm4. The own scan's control failed until the encoding was corrected to `0xE303072B`.)
- **Widened re-run (UPD):** `:DEF_FW1` and `:DEF_FW2` have no MOVW/MOVT, no ADR, and their any-alignment hits are exactly the aligned literals.
- **Verdict: HOLDS-SCOPED.** "No held code forms `:DEF_FW1` on an automatic path, and the chain ignores each attempt's return." Whether `:DEF_FW1` is "never tried automatically" also depends on unheld record content.

**N2.** No scanner: the same fixed-site CLAIM-C words as N15. **FAIL.** The N15 emulation shows a second automatic, volatile, APP-independent route. With a blank strap name (this unit's live configuration, T-300), an existing `D:\firmware.brn` goes to `0x4000F270`. "Exactly one … a non-`.brn` file at a strap-supplied card name" is false. **This undermines** H13 #1 and the feasibility map §3 row 1 ("Exactly one automatic volatile APP-independent route"). It also undermines §1 row 2's parenthetical "the default name `D:\firmware.brn`, the `.brn` class", which implies the ISP route. Route membership now depends on the name length as well as the extension.

**N3.**
- **Scanner and scope:** `check_v1` V1a, the four arms (cond AL, `b 0x40000D04`), and V1b, every B/BL/BLX(imm) in `[0x40000C70,0x40000D10)` with a target greater than its VA.
- **Blind spots:** non-immediate PC writes (`pop {pc}`, `ldr pc`, `bx`, data-processing with Rd=PC), and callee behaviour.
- **Control (`t305-n03-n04-dispatch.py`):** P1, a planted backward `b 0x40000C70`, makes V1b bite. P2, a conditional arm, makes V1a bite. P3, `pop {pc}`, is **blind** in V1b. The own capstone class scan ("any PC-writing instruction or backward immediate branch") catches P1 and P3, and finds nothing in the original range. `0x40000D04..0x40000D0C` is `ldr`, `bl 0x4007AC04` (printf), `mov r2,#0x10`.
- **Verdict: HOLDS** for the stated range.

**N4.**
- **Scanner and scope:** V1d fixed sites, `0x4001BD54 bne → 0x4001BE58` with the epilogue `pop {…,pc}`.
- **Control:** P4 retargets the `bne` to `0x4001BE34` (before the `blx`), and V1d bites.
- **Own path trace:** after the taken branch the path is `0x4001BE58, BE5C (pop) → 0x4001BF0C..BF14 (pop) → 0x40000CDC → D04, D08, D0C`. The return edges come from the proven link sites `0x4001BF08` and `0x40000CD8`. The only call on that path is `bl 0x4007AC04` at `0x40000D08`, and `blx r0` at `0x4001BE44` lies in `[0x4001BD58,0x4001BE58)`.
- **Scope note:** the calls made before the gate on the NAND arm were not audited as non-boot: `0x4001AAAC`, `0x4001B4E4`, `0x4001B744`, `0x4002BDE8`, `0x4001ABA0`, and `0x4002B7FC` itself.
- **Verdict: HOLDS** for "the automatic-boot `blx` is not executed on the bad-header path".

**N5.**
- **Scanner and scope:** `check_v4`, an LDR-literal pool census of the four ISP ranges, asserting that five **APP-image** VAs (`0x405B5C38…0x40648B34`) are absent. The UPD runs alone at `0x40000000`, and its slice ends at `0x400A2C00`, so a UPD pool can only hold those values as coincidental data. The check cannot detect a UPD-native verifier.
- **Control (`t305-n05-n07-isp-constants.py`):** P5a, a planted APP VA, bites (mechanics). P5b, a planted UPD-native MD5 constant `0x67452301` in the same pool slot, is **BLIND**: `check_v4` reports no failure.
- **New scanner:** 13 algorithm word constants (MD5/SHA-1/SHA-256/CRC32/AES-Te0), MOVW/MOVT-built forms of those constants, and 7 byte-table signatures (AES sbox/inverse sbox, SHA-256 K big- and little-endian, MD5 T, CRC32, CRC16-CCITT), over the **whole UPD**. The controls bite for the word, the MOVW/MOVT pair and the byte table. A positive reference scan of the APP finds 19 hits (MD5 A/B/C at `0x405B5C68..`, reflected CRC32 at `0x40649230`, …). **The UPD has 0 hits.**
- **Blind spots:** a hardware crypto engine reached through MMIO or a device op; custom keyed schemes without standard constants; RSA bignum code (no constants); and verification outside the held images (cf. the "auth call" in T-299's stage-transfer stub `0x400123DC`, which is outside the ISP ranges).
- **Verdict: HOLDS-SCOPED** on the new evidence: no standard software hash, MAC or cipher constant exists anywhere in the UPD. The recorded V4 evidence should be superseded by this.

**N6.**
- **Scanner and scope:** T-302 V2's "no write before the guard" is a direct-BL census over `[0x4001831C,0x40018420)`, which covers the **checksum** reject only. The validation itself was correctly scoped; the §1 wording generalises it.
- **Control (`t305-n06-reject-order.py`):** a recursive-descent CFG of the engine from `0x4001831C`, with both `ldrls pc` jump tables and the 3-attempt retry edge. Device-op attribution uses the nearest earlier writers of the `blx` register and of `r0`: `blx Rx` with `Rx ← [Ry,#0x60]` and `r0 ← mov #k`; the worker is `bl 0x400176CC`. The op semantics (1/2/3/6/7 = write) are taken from T-302 §3 and were not re-derived. A synthetic plant (op-3 before a reject) is reported, and an op-5 read is classified as non-write. A first draft misattributed `blx` targets across instructions; it was fixed by the nearest-writer rule.
- **Result:** the checksum (rc 9), storage-type (rc 0x14) and first-attempt FW size-fit (rc 8) rejects have **no** write-shaped call on any entry→reject path. The **DRAM-parameter magic reject (rc 0xF, `0x40019C88`) has the op-1 disk-image write `0x400189EC` and the FW workers `0x40018B10`/`0x40018B60` on first-attempt paths.** With the retry edge included, every late reject follows writes. Path feasibility is not modelled. The result agrees with the analyst's own stage order and with its sentence "a late-stage failure re-runs the earlier writes".
- **Verdict: FAIL as worded** ("a rejected container returns before any write-shaped call"). **HOLDS-SCOPED** for the checksum, storage-type and first-pass size-fit rejects. The parser magic rejects (`0x40016758`, a separate function) were not re-tested by this CFG. **This undermines** the H13 #4 phrasing and the T-302 B2 sentence "Rejection returns −1 before any write-shaped medium call". A container with a valid sum but bad `DRAMPAR3` parameters is rejected **after** FW1 is written.

**N7.**
- **Scanner and scope:** `check_v5` over the four ISP ranges: whole words and pool values in `{0xA2C00, 0x200, 0x40000200, 0x400A2C00}`, plus `(w & 0xFFF) == 0x200`.
- **Control:** P7a, a planted pool value, bites. P7b, `add r0,r1,#0x200` (a DP immediate encodes as imm12 `0xC02`), is **BLIND**. P7c, MOVW/MOVT `#0xA2C00`, is **BLIND**. This is a **validator-side defect in T-302 V5**: the imm12 predicate only sees LDR/STR offsets.
- **Widened own scan:** DP immediates, excluding the S=0 opcode-10xx space (MOVW/MOVT/MSR, the F106 class, with its own control). It finds **11 sites with `#0x200` that V5 missed**: `0x400167B0 0x40016810 0x40017410 0x40017480 0x40017988 0x40018CF8 0x40018D00 0x40019130 0x40019138 0x40019998 0x40019D50`. All 11 were classified by capstone as non-loader uses: the header-read length, a handle struct offset, sector-size locals, round-up/align, `min(n,0x200)` chunk clamps, and a `malloc` buffer plus `0x200` verify compare. There are 0 MOVW/MOVT loader values.
- **Structural note:** container word `[0x14] = 0xA2C00` (the HDR1 offset) in all four containers, so the loader's end is itself a container field. Field-relative addressing cannot be excluded by any constant scan.
- **Verdict: HOLDS-SCOPED** ("no CPU-side constant in the ISP ranges is a loader-region bound, and every traced write source is buffer + container field"). The physical consequence, "the ISP never rewrites the first stage", rests on device-side target addresses (ops 1/2/3/6/7 and rawC), which are unheld and **UNKNOWN**.

**N8.** `check_v8` over `[0x400874E8,0x40087568)`. Control (`t305-n08-reset-candidate.py`): loop-to-entry, `b .` and `bne .` each make V8 bite. An MMIO "reset" store planted at `0x4008754C` is blind, as expected: a reset requested by a register write is not a control-flow feature. **HOLDS-SCOPED**, and the UNKNOWN grade must stay. The body writes `0x10015886`/`0x10015871` (via `0x40069E64`) and calls the IPC service `0x4006A064 → 0x40069ECC`.

**N9.**
- **Consumer side:** the 18 `v_controls` (bit-8 plants bite; bit-9 and MOVW/MOVT non-consumption hold; the F106 class is covered) re-run 18/18.
- **Writer side (`v_census` with `v_resolve`):** the `t305-n09-n10-strap-census.py` plants bite for a literal base + `strh #0x54`, `mov`+`orr` + `strh`, MOVT-then-MOVW + `strh #0`, and `strb #0x55`. **The canonical MOVW-then-MOVT full address is BLIND.** This is a **`v_resolve` defect**: scanning backwards it stops at the nearest writer, the MOVT, and returns `None`. The report's "MOVW/MOVT chains" coverage claim is therefore wrong for the usual order.
- **Widened:** no MOVW/MOVT pair forms any `0x1000xxxx` value in either slice. The only three `MOVT #0x1000` words are in data (APP `0x40B4EF18`, `0x40BB2EC0`; UPD `0x40090038`). The defect therefore hides nothing here.
- **Blind (re-demonstrated):** a base passed from the caller, a base loaded from memory, and STM. The resolver resolves about 10–15% of transfers.
- **Verdict: HOLDS-SCOPED** (the 55 accessor sites plus the resolvable-base census; DMA, other cores, the kernel and the boot ROM are outside).

**N10.** Plants bite for `bl twin`, `bne twin`, `ldr r3,=twin; blx r3`, an aligned literal, and the MOVW lo-half `0x7DDC`. **ADR is blind in the original** and bites in the own scan. The widened re-run on APP and UPD finds no branch of any condition, no literal, no indirect pair, no ADR, no MOVW/MOVT pair, and no literal(base)+ADD forming `0x40057DDC`/`0x40057DDD`. **HOLDS-SCOPED.** Relative-offset tables and register-computed pointers remain blind.

**N11.**
- **Original controls:** the 4 original controls re-run and bite (66/0).
- **Blind spot B1:** the squashfs is **gzip-compressed** (superblock compression id 1, flags `0x2C0`), so the original "absent from SquashFS" leg searched compressed bytes. That leg was near-vacuous for file contents. **New (`t305-n11-pa0-installer.py`):** every zlib stream is inflated in memory (201 streams, 22,118,913 B), and a planted compressed SEQ is found. On the original there is no SEQ, no 7-branch window and no shape. Completeness against the squashfs inode/fragment tables is not verified.
- **Blind spot B2:** a scattered-literal installer (`ldr`/`str` per word) is invisible to `find_all`. The own ≥5-of-7 branch-literal cluster scan bites on a plant and finds none in the APP, the UPD or the Image.
- **Blind spot B3:** an installer that **computes** branch words (`0xEA000000|off`) is invisible to every constant scan. This is irreducible.
- **Verdict: HOLDS-SCOPED** for the sequence's absence. The parenthetical "(and so its installer)" is **not supported** by an absence search.

**N12.**
- **Original scanner:** none; T-299 is a fixed-site trace of `RawCBootGet`, the NAND registrant and `0x4000F564`.
- **New census (`t305-n12-rawcboot-callers.py`):** the control bites. **6** direct BL callers of `0x4001C78C`, with no literal, ADR or MOVW/MOVT reference:
  - `0x4000E0EC`: a lister over a `malloc(0x2A0)` buffer.
  - `0x4000EF9C`: an ioctl-style API that copies a **0x3C-byte record prefix to a caller-supplied pointer**.
  - `0x4000F564`: traced by T-299.
  - `0x4001BD84`: traced by T-299.
  - `0x4001CF14`: **assembles a full 0x1000-shaped area** (`r6+0x40+i*0x2A0`, summed over `0x1000`) for the rawC update.
  - `0x4001DB00`: an SPI-class registrant that frees before the getter/`blx`.
- **Not decidable offline:** `free()` does not scrub, the UPD heap base is unknown (T-299 validation already graded that leg INCONCLUSIVE), and the destination of the 0x3C copy is unknown.
- **Verdict: HOLDS-SCOPED** ("no held code keeps a live pointer to a record copy past the boot callback on the NAND/SPI/`0x4000F270` paths"). Physical RAM residency is **NOT TESTABLE OFFLINE**. Settling it needs the heap placement plus the APP's init clearing, or a live read of the candidate region.

**N13.**
- **L1 parser:** `t285_annotate.py` `build()` consists of exact regression equalities (C1 sum, C2 runs, C3 identity, C6/C7 MMIO, C8 page table), and **all 5** PA-0 plants bite: `L1[0]` section, `L1[0xF]` page table, `L1[0x400]` rebased to 0, `L1[0x3F0]` repointed at the PA-0 window table, and `L1[0x101]` as a PA-0 supersection. The own L1 decoder bites 4/5; the repoint needs the L2 walk.
- **L2 parser:** there was **no committed L2 parser**. The runbook §42 statement "zero out-of-window entries" had no script. The own short-descriptor decoder (`t305-n13-live-maps.py`) bites on 3 plants (small page PA 0, large page `0x40000000`, small page at `0x3F010000`). The capture decodes to 16 large pages at `0x3F000000` and 240 faults, 0 violations.
- **Capture provenance:** the L2 `.bin` is **gitignored**. The committed `.txt` rendering was parsed and equals the local `.bin`.
- **Completeness dependency:** the JSON has 1030 keys, all below `0x800`, consistent with TTBCR `0x21` (N=1, PD1=1, so TTBR1 walks are disabled), per the runbook log. The RES_COUNT/RES_SUM fingerprint is computed by the **same** device payload, so it shows self-consistency, not independent completeness. Independent support comes from the live `L1[0]==0` pre-checks and the low-VA faults.
- **Dormant table:** the window table at `0x3F006000` maps PA 0 (16 large pages) but no L1 entry points at it. It would become live if any L1 entry did.
- **Verdict: HOLDS.**

**N14.**
- **(c), the `ResetUIDefaultSetting` callers:** the committed `t232_language_incident.py` has no caller census for `0x404D95EC`; the claim was prose only. Own census (`t305-n14-0x1025-inventory.py`): the controls bite (a planted `blne` and a Thumb-bit literal). There is exactly one branch site, `0x405CABF0`, and no literal, ADR or MOVW/MOVT reference.
- **(a), "no other callee touches REC":** the script checks REC literals only inside the case body. Own depth-≤3 closure from each of the 15 call targets: only #1 (`COLDDATA_SAVE`) and #11 (the reset; REC literals at `0x40158A08`, `0x4012526C`, `0x40125284`, `0x40513968`; getter `+0xC4`) reach REC. The control (a REC literal planted in callee #6) bites.
- **(b), "nothing writes the record after the save":** in #11's closure every REC-literal base is used for reads only (32-word straight-line window). The control (a planted `strh` at `0x40125270`) bites.
- **Blind spots:** register `blx` sites in the closures (0–14 per callee), REC passed as an argument, depth greater than 3, and concurrent tasks writing REC (T-232 itself infers pre-save RAM divergence from normal firmware activity).
- **Verdict: HOLDS-SCOPED.**

### 2.3 Validator-side defects found in the existing tests (none edited)

1. **`tests/t297-validation.py` CLAIM C** checks edges but not addressing, so it is insensitive to the F107 class (N15/N2).
2. **`tests/t302-validation.py` `check_v4`** tests APP-image VAs in UPD pools, so it is vacuous for a UPD-native verifier (N5).
3. **`tests/t302-validation.py` `check_v5`**: its `imm12==0x200` predicate misses DP immediates (11 sites) and MOVW/MOVT (N7).
4. **`tests/t301-validation.py` `v_resolve`** returns `None` for the canonical MOVW→MOVT order. The W6 "MOVW/MOVT chains" coverage statement is wrong. There is no consequence here, because no such pair exists (N9).
5. **`tests/t296-early-pa0.py`** searches raw gzip-compressed squashfs bytes (N11).
6. **No scanner or control existed** for: the N12 caller set, the N13 L2 judgement, and the N14 (a) and (c) claims. These rested on prose or a manual trace.

### 2.4 §1 citation notes and the excluded F104 example

- **N11:** confirmed that no separate validation report exists. This T-305 record is the first control-bearing validation of the absence.
- **N13:** `b2p-window-tables-2026-12-02.bin` and the other capture `.bin` files are gitignored. Only the `.txt` renderings and `l1-map-complete.json` are committed.
- **N14:** T-232 has no validation report, and its script implements neither (a) nor (c). The cited "T-237 N2" concerns writers of `SetupPara+0x14`, not the 0x1025 inventory.
- **F104 (excluded row):** the corrected claim (feasibility map §3 row 1: "a held writer of `0x10001300` exists at `0x40000240`, dispatched via `0x400124D8` — cold-boot reachability UNKNOWN") is a positive plus a scoped UNKNOWN. **No negative remains.** The only residual "only/never" wording in that area is §1 row 2's "the UPD's `0x88888888` store executes only when the UPD is itself the incoming main", which is an explanation of a live value, not a negative any listed conclusion rests on.
