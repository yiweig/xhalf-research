# Failed attempts and negative results

Preserved per `AGENTS.md`: do not erase these to make the narrative cleaner. Each entry states what was tried, what happened, and the lesson. Sources: T-001 `research/firmware-format/experiments.md` + `container-map.md`, T-002 `research/icatch/hardware-evidence.md`, T-003 `findings/validation.md`.

## F1 — "Big-endian header reading would be out of file range" — FAIL (T-003 C1b)
Claimed in T-001 §3.1 as support for little-endian header slots. Validator: BE readings of slots `0x14` (`0x002C0A00`) and `0x18` (`0x003C0A00`) are *inside* the file in all four versions (8/28 BE slot readings in range); bytes there are high-entropy payload with no identifier. LE survives on the pointer-target test (24/24 vs 0/24), not on range. Lesson: quote the discriminating test, not a convenient-sounding one.

## F2 — Trailer blob as a plain digest — FAIL (T-001 §6.1)
Tested SHA-256/MD5/SHA-1 (prefix/suffix match) and CRC32/adler32 (any word) over `[0,T)` and `[0x200,T)` against the 256-byte trailer blob in 1.20/1.30/2.00: all FAIL. The blob is not a plain hash of the preceding content. No key search or forgery was attempted. (Hypothesis H4 remains open via proper key verification only.)

## F3 — Signature/magic scan false positives — FAIL as component evidence (T-001 §8)
3,779 `PNG` and 1,361 `MZ` hits in 1.01 (two "PNG"s 0x118 apart — impossible for real files); `FAT16   ` strings at `0x9E556`/`0x99E926E` with no `0x55AA` and nonsense geometry are string literals, not volumes; the single `gzip` hit is below random expectation. Zero hits for ELF/PE/uImage/DTB/zip/xz/7z/zstd/lz4. Lesson (project rule): a string or binwalk-style signature alone is not proof of a contained component.

## F4 — In-file firmware version identifier — FAIL / INCONCLUSIVE (T-001 §1)
No string or field in any file identifies releases 1.01/1.20/1.30/2.00. Candidates examined and rejected: `0.001.000` (container version, in all three trailers), `SIDC_DEVICE_VERSION`/`VISION_ID` (USB/PTP templates), library `ver1.x` strings (identical in all files), `firstburn` numbers (per-version but not mappable to labels). Labels stay PROVISIONAL (H1).

## F5 — Counting strings with `grep -c` — FAIL method (T-002 §3.2, confirmed T-003 §6.1)
`grep -c IMX283` returns 2 while true occurrences are 3 (three hits on two lines; these images have almost no newlines). Also: `V50A: 2` in T-002's table counts the `V50A` prefix of `V50AS`; standalone count is 1. Lesson: use occurrence counting (`grep -a -o … | wc -l` or offset scans) and token-aware matching on these binaries.

## F6 — fcc-notes hardware candidates not reproduced (T-002; T-003 C6)
- RAM candidate `2× Nanya DDR3L = 1 GiB`: contradicted by firmware strings (only `LPDDR3`; see H6) — recorded as FAIL *as stated*, not as proof of what is fitted.
- NAND `TC58NVG2S0H`, wireless `AP6256`/`SYN43456`: no supporting string or visual evidence found (INCONCLUSIVE, not disproven). Note the fcc-notes table double-counts one wireless subsystem as two rows (module AP6256 contains SYN43456) — proposed correction in T-002 §4.2, not yet applied to `hardware/fcc-notes.md`.
- FCC primary source unreachable from this environment: `apps.fcc.gov` 403, `fcc.report` 403, `fccid.io/pdf.php` Cloudflare challenge (T-003 §7). FCC PDF hashes therefore remain INCONCLUSIVE at primary-source level despite mirror agreement.
- `Long-Term Confidentiality: Yes` (T-002 §1.3) was not reproduced by the validator — mirror pages show `No` (possible per-exhibit vs application scope difference). Unresolved; the practical point (block diagrams/schematics not downloadable) stands either way.

## F7 — Validator's own bugs (T-003 §9, kept deliberately)
(1) First C5 run asserted 2.00's string offsets for all versions — false FAIL; offsets are version-dependent (fixed: exact ranges only for 2.00). (2) First `0xFF`-run scan reported every run as exactly 4 MiB due to a backwards `rstrip` condition — a check that "passed for the wrong reason"; after the fix, run starts independently reproduced T-001's table. Lesson: a check whose failure mode is a constant proves nothing; maximality assertions were added.

## F8 — Tooling gaps (T-001/T-002)
`binwalk` and `ent` unavailable (read-only Python substitutes used); `pdftotext`/`pypdf`/poppler not installed (blocks FCC photo work until T-006 tooling is approved); `icatchtek.com` unreachable (TLS/transport error) so the manufacturer's own V50 page could not be read and was not cited. One early T-001 probe crashed (`IndexError`) on a wrong premise; retained in its experiment log.

## F9 — Photo-claim overstatements blocked at validation (T-008 → T-010)
T-008's core photographic readings all reproduced independently (T-010 V1–V6 PASS/bounded), but the validator blocked three formulations, preserved here so they are not reintroduced:
- "**H6 FALSIFIED**" (unqualified): what was verified is contradiction *for the photographed unit*; the X-half-specific step inherits the DUT model-level PROVISIONAL grade, since no page shows an FCC ID/model label.
- "**therefore `V50A`/`V50AS`, not `V50M`/`V50MS`**": redundant (the marking already reads `V50A`) and rests on "in-package-DRAM parts cannot use external DRAM", which is engineering judgement, not evidence. Promote marking + external-DRAM facts separately; no variant conclusion.
- **Full chip suffix `SYN43456XVUBG`**: the validator independently read `…XKUB6`; suffix characters are ~8 px and neither reading is trustworthy. Cite only `SYN43456` (suffix unresolved). Same class of issue: `S0011A` is not a board-side marker (appears on both faces), and "DRAM #2 beside the SD socket" did not reproduce (connector type unresolvable; the SD interface is a separate board).
The underlying H6 reasoning error (T-002 §4.1: inferring fitted RAM from an SDK path string) is falsified for the photographed unit and withdrawn by its own author — see `hypotheses.md` H6.

## F10 — T-004/T-007 measurement and method defects (found by T-011)
- **Mislabelled coverage statistic (T-004 D4a FAIL as worded):** "best shift covers 37.90% of non-fill bytes" divides whole-4 KiB-block-identical bytes by the *whole domain length*; under its own stated denominator the figure is 55.54% (byte level) / 50.98% (64-byte windows), and 69.05%/65.47% within volume A. The derived claim "no single shift aligns most content" therefore fails T-004's own ≥50% criterion. H7's verdict survives only in the corrected form now in `confirmed.md` item 11. Lesson: name the estimator and denominator in the claim itself.
- **Unsound absence proof as described (T-007 §7):** searching a FAT volume's bytes for full filenames in ASCII/UTF-16LE cannot detect files stored as 8.3-only entries (`UIDATA.BIN`, present, yields 0 full-name hits). The absence conclusions survived via the tree parse and correct 8.3-form searches (T-011 D3), but the described search must not be cited as absence evidence.
- **Repeated offset typo:** `fat-parse.md` §3.2 prints the volume-B boot-signature offset as `0x78A51E` (holds `47 e1`); the correct `0x78A3D20+0x1FE = 0x78A3F1E` holds `55 aa`. This is the same slip T-003 already corrected once in `container-map.md` §5.3 — the prose was inherited. `confirmed.md` has the right value.

## F11 — "Legal under baseline ARMv7" and other legacy/T-012 overstatements (found by T-014)
- T-012's "all startup instructions legal A32 under v7 / `ARM:LE:32:v7` adequate — PASS" is **contradicted**: the four banked `msr sp_*` words at `0x8FE4C00–0x8FE4C0C` are not encodable in baseline ARMv7-A (LLVM decodes them `<unknown>` under `armv7`, cleanly under `armv7ve`/`armv8a`; the assembler rejects them for `-march=armv7-a`). Correct bound: A32-LE confirmed over decoded windows; v7VE vs v8-A open; use a v8-superset decoder language as a tooling choice. This also means the legacy repo's Ghidra `ARM:LE:32:v7` choice must not be copied blindly (Ghidra's language semantics were not tested).
- `DRAM CODE` is not a main-image identifier (it also occurs inside the updater at `0x510`); `SPCA6500 V000` is the unique marker.
- T-012's literal-consumption falsifier for the load base was discarded by its own author as instrument-dominated (60% out-of-range "hits"); the `0x40000000` base remains statistical. Recorded so nobody cites the discarded instrument.

## F12 — Load-base "dereference upgrade" overclaim (T-015, corrected by T-016)
T-015 upgraded H9a on the basis of the chain `[0x40000F78]=0x40000060 → [0x40000060]=0x4000148C → BXNE`, having tested only three alternative bases. T-016 enumerated all 4-aligned bases: **40,421** satisfy the same coherence test (span `0x3F1C8770..0x40000000`), so the chain is corroborative, not probative; and calling `0x40000000` the "runtime load base" conflated virtual with physical (MMU enabled, TTBR0 outside the image ⇒ physical UNKNOWN). The VBAR write is the real anchor. Lesson: sampled alternative bases ≠ a discriminating test; enumerate the hypothesis space when it's cheap. (Also recorded by T-016: REA's `undecodable` status and `procedure_pseudo_code` silently treating an address as a file offset produced misleading errors during validation — tool-behaviour facts, preserved in its addendum.)

## F13 — "No static writer" negative falsified (T-018, found by T-019)
T-018 reported no static writer of `[0x40E37C5C]` and graded the Linux entry INCONCLUSIVE. The writer exists: `0x40003064 str` in `FUN_40002FEC`, storing `0x50000000` (entry therefore `0x50008000`). It was missed because the address arrives through a literal-pool indirection (`ldr r4,=0x40003100`, whose content is the address) and sits after an early-exit error branch, so direct-literal scans and linear walks both miss it. Consequence recorded in `confirmed.md` item 18. Lesson: a "no writer" claim needs a stated search method that survives pool indirection. (T-019 also blocked, and the lead has not promoted: "direct evidence of core release", a scheduler "bitmap at +0xA4", ThreadX field names beyond validated offsets, and "System Timer Thread is the initial thread to run" — the timer thread's start flag is 0.)

## F14 — MIDR/MPIDR semantic error survived T-019 validation (corrected T-021/T-022)
T-017/T-018/T-019 labelled `MRC p15,0,Rt,c0,c0,5` as MIDR and T-018 explicitly denied MPIDR reads. Independent ARM-primary selector checks and raw instruction fields establish **MPIDR**, not MIDR (`c0,c0,0`). The masks test low affinity bits, not CPU revision. The branch targets and bounded ThreadX/Linux split stand; hardware core count and runtime execution remain UNKNOWN. Item 18 now uses the corrected semantics. Old reports are preserved and superseded by `research/icatch/T-021-mpidr-correction.md` / `research/validation/T-022.md`. Lesson: agreeing decoders reproduce selector operands, not the analyst's architectural-register gloss. Do not promote T-021's universal claims about impossible CPU identification or identical revisions across all cores.

## F15 — T-020 word offsets and exhaustive negative overclaims (found by T-023)
- `[0x40E37C5C]` in the file is **`0xE59F300C`**, as T-018/T-019 said; T-020's `0xEE013F10` is at `0x40E37C60` (+4 error). The settled AMP writer is unaffected.
- Final nonzero word is `bx lr` at **`0x40E38270`**; zero fill begins **`0x40E38274`**, not `0x40E38278`. Distinguish instruction address from end-exclusive boundary.
- The flag base is `0x40E37C34`, but the `+0x20` store targets `0x40E37C54`; pointer array base is `0x40E37C38`.
- T-020's "not a transfer / no in-image copy / never executed" inference is **not established**. Its reference classifier uses a 1020-byte backward scan, first matching loader, 40-byte instruction window and substring register matching; it follows neither CFG nor call arguments/constants and can confuse `r1` with `r10`. It is a locator, not an absence proof. Only inspected stores, name/callback uses and bounded censuses were promoted. Actual phase ordering remains UNKNOWN. Evidence: `research/validation/T-023.md`; T-020 preserved unchanged after validation.

## F16 — T-024 caller/table and function-role overstatements (found by T-025)
The claim that `0x4016B0C4` has no known direct caller was falsified by inspected `BL` sites **`0x4015D230`, `0x4030A100`, `0x4053E9E4`**. The second writer caller's entry is `0x402AE8AC`, but its actual `BL` is **`0x402AEAB8`**. Table `0x40D73350` is not established as uniform triples; it includes duplicated IDs, `0xFFFFFFFE`, and **`0x4016D110` at `0x40D733A8`**, omitted by the original handler list. Its dispatch semantics remain UNKNOWN. Self-log strings identify useful seeds, not exact function boundaries, encoder implementation, a fitted sensor, an active feature, or an end-to-end capture path. Item 20 promotes only independently inspected associations/edges, not those functional overclaims. Evidence: `research/validation/T-025.md`; T-024 preserved.

## F17 — T-026 connected-output claims needed dataflow/guard corrections (T-028)
- Writer `0x40169F14` has **non-contiguous** body `[0x40169F14,0x4016AF30)` + `[0x4016AF7C,0x4016B0C4)`. T-026's single range ending `0x4016B078` omitted actual code, including setup at `0x4016B0AC`.
- Output getters are single loads from BSS structure base `0x40F82094`, not through `*[0x40F82094]`. Setup at `0x4016B0AC` and teardown `(0,0,0)` at `0x4016B010` must not be reversed or treated as an unproven async buffer submission. Other callers use the same setup/length helpers; shared state does not prove JPEG provenance.
- Caller B flags are `4`: its branch at `0x4030A0DC` reaches initialization `0x4030A128` **before** the loop backedge reaches call `0x4030A100`. Instruction address order alone is not dataflow order.
- "No BL caller" for generic setter `0x401AD970` missed a tail `B` at `0x40185858`. A slot-address calculation and field setter are DATA FLOW, **not INDIRECT RESOLVED call targets**.
- Direct open/write/close and handle/buffer flow stand, but an unconditional/sufficient "small image → write" story does not. On the inspected branch, product/setup/helper guards and error exits at `0x4016AD48/0x4016AE4C` matter. T-028's initial feasibility wording was itself narrowed in its preserved §8 clarification. Product is low32(writer arg2 × arg3), not a proven pixel-area measurement. Execution and JPEG identity remain UNKNOWN.

## F18 — T-027 exhaustive negatives and T-028 test-coverage defect
T-027 called the encoder route "refuted within B" and the table consumer absent/unreachable. Its aligned-literal/direct-offset search does **not** cover generic routines receiving an embedded object/table pointer, computed addressing or external consumers. T-028 correctly leaves table/receiver/codec targets **UNKNOWN**. Math, strings and calls through unknown codec slots do not prove a JPEG implementation. No such refutation/identity claim was promoted.

Coordinator code review also found T-028's no-ADD/SUB test matches `bits[27:25]=100`, whereas A32 data-processing immediate uses `001`; it cannot establish absence of ADD/SUB constructions. Validator recorded this in `research/validation/T-028.md` §9 without silently repairing the historical script. The coordinator reran the preserved script (104/104 raw assertions, exit 0) but **does not count the invalid detector as supporting evidence**. Independent instruction/dataflow checks and guarded API edges are unaffected. T-026/T-027 and validator corrections remain separate, inspectable reports.

## F19 — RAM-route discovery overclaims rejected or narrowed (T-031 → T-033)

- **Apparent copy:** independent modulo-32 operand checking proves source=destination for all loop iterations (item 24). It is not replacement-byte ingress. “Vector-page refresh” is an unproven purpose, and “no control transfer enters” ignores exception/vector entry.
- **Mailbox:** identifying `0x100002F0` identifies the slot, not the target. `lr` returns to the poll loop, not the following publication block; that block's execution remains UNKNOWN. No-UPD-writer scans are bounded, and APP has a byte writer to the same provisional address; this does not prove external controllability or cross-image residency.
- **UART/cache:** accepting an address is not proof of arbitrary-buffer reception or its extent. The inspected shell cache helpers are D-clean / D-invalidate (some T-031 labels were swapped). D-only helpers do not disprove coherent execution with other state/maintenance. f=`0x5C4` writes SCTLR=`0x20C5187D` (M/C/I set), so grouping it under “MMU+caches off” is false. Actual shell state remains UNKNOWN; no-execute-verb is a method-bounded negative, not absence of a handoff.

Evidence: `research/validation/T-033.md` §§2–3,6,13 and independent `tests/t033-*`. T-031 is preserved unchanged.

## F20 — Recovery/parser, identity and address errors (T-032/T-031 → T-033)

- `0x4000FC70` writes a RAM marker `0x5A`; `0x400172AC` is not established as an executable-header/magic/checksum/length parser. The actual untraced operation is reached through `BL 0x40016F3C` at f=`0x1733C`. Card-local calls do not demonstrate persistent-write freedom or independence from installed main.
- `:RAWCBOOT5` maps to `0x60000000`, not `0x50000000`; additional tokens exist. An inspected routine returning without a demonstrated slot handoff does not prove no later handoff exists.
- T-032 §10's APP `FFSD_BRN` absence contradicts primary bytes and its own §11/JSON (APP f=`0x984`, original `0x8FE46A4`). Presence alone proves no accepted-image contract. `spiBootCmd` duplication in APP was also overstated. Claimed APP recovery-string association with code `[0x380,0x640)` was not demonstrated.
- `0x4006B194` reads 16-bit MMIO `0x10004054`, not MIDR. CP15 `c0,c0,5` is MPIDR, not MIDR. APP pointer `0x4000148C` is at f=`0x60`, not f=`0x5C` (which is NOP).
- Exact “ARMv7-A” and mutually exclusive physical residency are unsupported. Existing validated A32/ISA bounds stand (item 13); common virtual/link base does not establish physical placement or boot policy.

Evidence: `research/validation/T-033.md` §§4–7. Both discovery reports remain unchanged; code presence, missing direct callers, and boot-themed strings are not independent recovery evidence.

## F21 — T-033's own range and acceptance-condition defects (corrected in its §13)

Mailbox window including `BX r1` ends at UPD f=`0x3EC` (original `[0x5D0,0x5EC)`), not f=`0x3E8`. Loop/tail window ends at f=`0x4D4` (original `[0x694,0x6D4)`), not f=`0x4D0`. “16/16 branches” is overbroad: seven leading branch words precede the FIQ body. None of that phrasing supports an exact ISA claim.

The initial next-experiment FAIL condition incorrectly excluded fixed destinations; fixed RAM can receive executable replacement bytes. Superseding §13 accepts fixed or computed destinations with loaded-byte→entry and cache/ABI evidence. Only positive contradiction or required persistent modification falsifies the scoped RAM-only route; a bounded missing handoff/unresolved callback stays INCONCLUSIVE. Required persistent modification says nothing by itself about recovery independence. The validator retained its original text and appended corrections; the coordinator did not edit its report/scripts. Probes/scans produce inspectable evidence, not a reported assertion-suite pass count.

## F22 — Card-route FAIL and entire-file claims overreach (T-034 → T-035)

T-034's overall **FAIL** is superseded by **INCONCLUSIVE**: conditional write-shaped paths, an unresolved driver/medium and no located handoff do not prove mandatory persistence or a positive contradiction of every RAM-only candidate. This does not certify safety. Exact driver target, medium, required effects and loaded-byte→entry remain UNKNOWN. A heap input being freed does not exclude relocation/copy or dispatch inside an untraced callee. No independent cold-recovery entry was found.

The universal "entire file/exact-size heap buffer" claim fails: allocation failure halves/32 KiB-aligns capacity and can succeed with a prefix-sized buffer; reads compare against capacity, not total size. With capacity<size, the fd stays open into the parser/engine, allowing range fallback through `0x40017654`. The report's "truncated-file guard, fd already closed" interpretation is therefore not general. Descriptor+`0x0C/+0x14` hold capacity; only +`0x08` is zero. Corrections also include actual `f=0x1048` LE word `0xEB003B08`, checksum backedge `f=0x183FC` (not `0x183F8`), free call `f=0x171C4` (not pointer load `0x171C0`), scratch free call `f=0x16FF4`. Literal-resolved BLX edges are **INDIRECT TARGET RESOLVED**, not DIRECT; unresolved object methods remain UNKNOWN.

T-034's 42/42 suite did not test these semantics: retry checked only a backedge, caller scan used cond=E only, transfer scan only reader `ldr`/`bx/blx r5`/pop and missed conditional LDR-to-PC/engine dispatch, descriptor checks used string containment and mislabelled capacity as zero. T-035 independently decoded the guards and found a fixed-target engine switch; no loaded-byte entry follows. T-034 report/scripts remain unchanged. Evidence: `research/validation/T-035.md` §§2–7 and Addendum A; items 27–28/H12.

## F23 — T-035 validator defects and scope corrections (superseded by its Addendum A)

Lead review found a vacuous parser LDR-to-PC selector (`"ldr"` vs emitted `"ldr*"`) and an ADD/SUB decoder accepting any DP-immediate opcode without rotation. Validator corrected its own tests, retained the defects in Addendum A, added Capstone operand positive/negative controls and MOV/CMP/rotated ADD/SUB controls. Updated `tests/t035-verify.py` SHA-256 `37e8354f37fea5e972ecc26291dae82ccfcd8f56f3aa195605ff8a9192018eb5` ran 70/70, exit 0, by validator and lead. The count is not evidence for mandatory persistence or complete executable-flow coverage.

Also superseded: seven switch entries have **four**, not five, unique targets; the observed local skip guards do **not** prove joint parser acceptance/global success of an all-empty/no-write container. C11's initial "positively shown false as every" wording is withdrawn to conditionality only. Resolving a write method alone would not prove globally mandatory persistence; any future FAIL must be scoped to the payload class with a required persistent path. The linear indirect tracker ignores CFG joins/call-clobbers, so its 31 literal classifications are not proof of all runtime targets. Decision-critical engine literal `f=0x172A0 → 0x4001831C` was separately decoded. Original T-035 body is preserved; Addendum A controls. Overall INCONCLUSIVE unchanged.

## F24 — T-040 absolute negatives and evidence-row defects (found by T-042)

- **T040-14 FAIL as worded:** "no execution-oriented preparation (I-cache invalidate…) associated with received USB buffers / the only preparation observed is data-coherency" is contradicted **in the same dispatcher**: sub-commands `0x4F1–0x4F7`, state 6 → `FUN_401EB1EC` I-cache-invalidates `[buf,buf+0x800)` (CP15 `c7,c5,1`/`c7,c5,7`) and `blx r6` (`0x401EB398`) — validator-discovered, machine-checked (`tests/t042-boot-path.py` 24/24; confirmed item 32). The narrower claim survives: the traced 0x76 RX→write chain has only data-cache maintenance (DCIMVAC `c7,c6,1` / DCISW `c7,c6,2` via `0x400029C0`; the "RAM-patched helpers" gloss was unsupported — static dispatch tables). Ironically, T-040's own §8 recommended tracing `0x401E1C10`, which is exactly the site that exposes the path. Lesson: an absence claim scoped to traced functions must not be phrased over the whole subsystem, especially where a known unmodeled body remains.
- **T040-12 blanket scope FAIL as worded:** "inspected USB/vendor/PTP handler functions" exceeds the seven audited functions; `FUN_401EC1C4` (in the 0x76 chain) calls a runtime method `[obj+0x60]`. Corrected seven-function wording in T-042 §9.1.2 (162/162 literal-code targets, `tests/t042-indirect-audit.py`).
- **T040-11 evidence row wrong:** `E3A03004` is at `0x405B9334`, not `0x405B9338` (`E5843004`); the claim survives, the citation does not. `t040_evidence.py` never checked that word, so 93/93 did not cover it.
- **T040-13 framing overstates discrimination:** zero direct transfers to `0x40056798` exist **anywhere** (all six call sites are LDR-literal+BLX), so "no direct BL from the PTP window" is vacuously true; its mask also conflates BL/BLX(imm) and misses H=0. Stronger verified negative in T-042 §5.2. Also: `t040_indirect.py` is a context dumper, not a test (exit 2 bare); `FUN_405EFDDC` end is `0x405F19E0`, not `…DF`.

## F25 — T-041 test defects and evidence-detail errors (found by T-042)

- **`t041_negatives.py` N5 vacuous** for `0x10001300` and all base+offset straps: it counts literal slots equal to the full address, of which there are none by construction (code uses base `0x10001000`+`0x300`). The report's "justified by two methods" and "only one literal `0x10001000` slot" lines are rejected (five slots; two distinct ones used). The claim itself was independently reproduced by `tests/t042-addr-census.py` (2 UPD reads, 0 APP, 0 writes, with controls).
- **`t041_state.py` false positive:** stale tracked base after `add r3,r2,r4` reports a "write to `0x100040B5`" at `f=0xF98` that is actually a stack store. Genuine `0x10001300`/`0x10004054` sites reproduce.
- **N1 mask loose:** the "strict 7×b" signature accepts `B` and `BL` (`((w>>25)&7)==5`); exact-`B` re-run still yields exactly 2 hits, so T041-6 survives with corrected description. N3 tested only LDR-literals despite "literal/movw-movt" wording (validator tested MOVW/MOVT separately: 0).
- **Evidence detail:** "`r6` = a 0x10000-byte heap buffer" is wrong — `0x10000` at `f=0xFB94` is the boot thread's stack size; the buffer size/provenance at `[0x400A2CB8+4]` is unestablished. T041-2's "no load/entry field" absolute is narrowed to a bounded negative over observed fields (HDR1 `+0x74..+0x80` unexplained). Overall T-041 INCONCLUSIVE verdict stands.

## Documentation defects to fix in source docs (found by T-003 §8, not yet applied — files are agent-owned)
D1 BE-range wording (see F1) · D2 "six u32 fields" should be "seven slots: one length + six pointers" · D3 volume-B boot-signature offset printed as `0x78A51E`, correct is `0x78A3F1E` · D4 `V50A: 2` substring artefact (F5) · D5 confidentiality wording (F6). `findings/confirmed.md` already uses the corrected wording.
