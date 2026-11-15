# Custom-firmware roadmap — revised mission (X half 2.00)

**Task:** T-106 (documentation and synthesis only). **Date:** 2026-11-14.
**Status:** planning document. No new disassembly, no decompilation, no execution, no emulation, no REA,
no extraction, no device / USB / serial / card / NAND interaction, no payload design, no `findings/*`,
task-board, Notion or prior-report edits, and no consultation of `yiweig/fujifilm-firmware-playground`.
Every address and grade below is quoted from a named source inside that source's own scope; nothing
was re-decoded for this document.

**Notion:** the task board row, Finding #46, Finding #47 and the H11/H12/H13 rows were read read-only.
Nothing was written to Notion; canonical status, grades and promotions remain the lead's.

**2026-11-15 addendum (owner Linux-subsystem reprioritization):** T-124 has since independently
validated `linux-rootfs.md` and supplied the reusable unpack/reproduction entry point. Findings
#53–#55 now govern the Linux identity, documented NAND geometry and scoped update-script claims.
The tool/extraction rows below are corrected accordingly. T-125/T-126/T-127 address AMPFS ingress,
NAND-acquisition planning and static persistent-modification feasibility respectively; T-056 still
prohibits untargeted APP/UPD disassembly, and no persistent-modification memo authorizes a package or
device write.

**Address convention.** `VA = 0x40000000 + slice_offset` is the **PROVISIONAL** link mapping used by
every source report. APP: 14,910,464 B, SHA-256
`80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`, image end `0x40E38400`,
container offset `0x8FE3D20`. UPD: 666,112 B, SHA-256
`4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`, container offset `0x200`.
All ranges are `[start, end)`, end-exclusive. No physical, MMU or cacheability claim is implied by a VA.

**Grades.** CONFIRMED / PROVISIONAL / UNKNOWN / FALSIFIED per `AGENTS.md`; DETECTED is observation
only. A string match never proves that the corresponding component exists or is used.

## 0. Sources, with scopes retained

| Tag | Path | State / use |
|---|---|---|
| T-103 | `research/disassembly/T-103-raw-capture-feasibility.md` | investigator report, commit `8457ef2`; claims to test, not authority |
| **T-105** | `research/validation/T-105.md` | independent validator; **governs every corrected T-103 claim** (Finding #47) |
| T-104 | `research/firmware-format/T-104-tooling-capability.md` | tooling survey at `8d5b8c9`; five investments |
| T-102 | `research/decisions/boot-reversibility-recovery-decision.md` | four offline recovery items O1–O4; the T-101 risk language governs |
| T-097 | `research/decisions/ram-execution-route-selection.md` | DUAL-TRACK, USB-primary; Gates 0–5 |
| T-086 | `research/decisions/h12-h13-evidence-state-2026-11-13.md` | H12/H13 edge map, commit `d0a05ef` |
| lineage | `findings/confirmed.md` items 17–22 (frozen, quoted only) | ThreadX, still request→writer, JPEG table/codec slots, H11 bridge |
| Notion | Finding #46, Finding #47, H11/H12/H13 rows | read-only; used to avoid re-litigating resolved edges |

**Finding #47 (lead-canonical, from T-105):** the shipped still pipeline is raw-aware and allocates
raw buffers in the product path; a dormant `.RAW` save stack exists but is not shown saving stills;
the RAW limitation is firmware/product configuration (**PROVISIONAL**), not demonstrated hardware.
T-105's own decisive sentence is the roadmap's starting point: **allocation ≠ capture.**

**Finding #46 (lead-canonical, from T-099):** USB bulk-OUT endpoint binding is resolved —
`halusbBulkDataRx` drains EP3 OUT, which mode 4 itself configures. The endpoint item in T-097 Gate 1
is therefore **closed** and is not a backlog item here. The separate **EP3-enable** trace remains
open (T-099: binding PASS, enable untraced) and is reclassified in §6.

---

## 1. Mission restatement

**Primary — custom functionality plus non-persistent experimentation feasibility (H12).** "Custom
functionality" means changing what the camera does, understood first statically: where a feature is
implemented, what data drives it, and which runtime values would have to differ. Any later on-device
test is RAM-only and remains behind the existing approval chain; **persistent firmware replacement is
out of scope** (T-097 Gate 5, explicitly unsupported by the record). H12 itself remains **UNKNOWN**:
two static execution mechanisms exist, but no end-to-end replacement-byte chain is demonstrated.

**Secondary — risk understanding.** Keep the T-101 risk register current enough that no experiment is
described with a predicate it has not earned (non-persistent ≠ harmless ≠ reversible ≠ recoverable).

**Opportunistic — H13 (independent cold recovery).** Pursue only if an artifact, a document or an
approved observation appears. No primary task waits on it (T-097 C10; T-102).

**How this reorders the backlog.**

1. **Feature work moves from the appendix to the funded line.** T-103 §8 was a secondary inventory;
   it is now the work plan. RAW is the anchor because it is the only feature with a validated
   capability signal (Finding #47), not because it is the most desirable feature.
2. **Recovery work contracts.** T-102's four offline items (O1–O4) are no longer a parallel workstream:
   two are reclassified as H12-supporting and kept warm, one is dropped for now, and the two
   physical/documentary ones are deferred behind explicit triggers (§6). The T-102 stop rule stands.
3. **Tooling becomes a first-class deliverable.** T-104 measured why feature questions die: no
   APP-wide seed index, no attribution from site to function, no persisted function index, no
   resource-content layer. Feature work that skips these investments re-pays the T-024 manual hunt
   for every feature.
4. **H12 is a constraint on execution, not a prerequisite for static feature analysis.** Reading where
   a feature lives needs no execution. Conversely, a future Gate-4 experiment needs an observable
   effect; a feature-level effect (e.g. a raw file appearing) is one candidate, but that is a
   *speculative synergy*, not an authorization and not evidence that the feature runs.
5. **H13 does not gate feature work.** The pre-main selector is still absent, and no feature task can
   supply it (T-086 §4.2; T-102 Q4 E1).

---

## 2. Ranked custom-feature inventory

**Ranking rule:** evidence readiness for a first *demonstrated* change, weighted by user-visible value
and by independence from unresolved capture edges. This is deliberately not a desirability ranking —
RAW+JPEG and film-camera modes are high-value products that rank low on readiness. Each row's
confidence is about the **static feasibility claim**, not about runtime behaviour.

| # | Feature | Feasibility evidence (grade) | Responsible subsystem | Data-driven vs hardcoded | Complexity | Confidence | First missing evidence |
|---|---|---|---|---|---|---|---|
| 1 | **RAW single-frame capture/save** | Raw pool gate statically non-zero: constructor `0x4012C238` sets `[obj+0x1e8]=1`, `[obj+0x1f0]=4` (`0x4012C3CC`, `0x4012C370`); callers `0x4012C5FC`/`0x40166EFC` never zero it. Typed descriptor + CFA model (jump table `0x4049F174`, `desc+0x13 & 0x7f`) with a second consumer `0x402CDF5C`. CDSP raw source ids and a "DoRaw to yuv" path exist. `saveRaw` engine is `pvraw`-debug-only; `.RAW` writer `0x4051F210` is orphaned (0 refs). **CONFIRMED (allocation, format model); PROVISIONAL (limitation class); UNKNOWN (still fill/save).** | sensor readout + snapshot pool + CDSP + file output | mixed: frame descriptor/bit mode data-driven; product mode config and gating hardcoded | High | CONFIRMED (allocation) / PROVISIONAL (end-to-end) | The `+0x148` invoker and the still-capture descriptor construction (width/height/bit-mode/CFA producer). |
| 2 | **JPEG parameters** (quality, size, tables) | Writer `0x40169F14` body `[0x40169F14,0x4016AF30)` + `[0x4016AF7C,0x4016B0C4)`; per-write length check; quality default 400 via `[obj+0x134]`; DQT copy at `0x4016D110`; size estimator `0x4016D074`; `PbMenuQualityDrawer` exists. T-103 §8: study feasibility High, confidence MED-HIGH. Codec target `[0x40F8203C]` UNKNOWN (T-027). | JPEG encode | default hardcoded; menu/quality data-driven | Medium | MED (static) | Menu/setting → `[obj+0x134]` mapping, and resolution of the codec slot `[0x40F8203C]`. |
| 3 | **Metadata / file organisation** | EXIF modules (`exif_hdr.c`, `exif_ifdinit.c`, `exif_filemake.c`), `store_action.c`, `ICAT0001.JPG` default, DCF-like numbering. IFD init tables enumerable; T-103 §8 rates HIGH (studyability). | file/VFS output + EXIF | templates and tables; filename/numbering partly hardcoded | Low–Med | HIGH (study only) | Which table entry selects filename/numbering, and whether `store_action` is the sole naming path. |
| 4 | **Shooting controls / settings** | `SetupMenu*`, `ActLog_*` structures, settings model, `SetupMenuReset*`, NVRAM defaults; T-103 §8 MED. The UI mode `0x7000` site `0x405C88C4` has one verified caller (`0x404D5C78`). | settings storage + UI | data-driven with NVRAM defaults | Medium | MED | The settings record schema and **which setters persist** (save-helper call depth), i.e. the NVRAM boundary. |
| 5 | **Film simulations** | Selection/effect layer only: `ViewMenuFilmSimuCfgVirtualScreen`, `FilmFilterSubLcdDrawer`, `View_DrawFilmSimuFilter`, `nXFilterSelect`; effect index flows to `ViewOsdMainDrawFilmCameraModeGetFilmImgRes`. Per-filter parameters likely in IQ/effect resources outside APP. T-103 §8 MED. | ISP/DIQ tuning + UI | selector index data-driven; parameter values in resources | Medium | MED (selector plumbing); LOW–MED (parameter values) | Selector-ID → IQ/effect resource record mapping; blocked on the resource classifier (T-104 #4). |
| 6 | **RAW + JPEG simultaneously** | Pool allocates raw, YUV, RGB and VLC per sensor (`0x40164800`, strings `0x40B08DED/32/59`), but the write path is **single-buffer** (`0x40F82094+0xC4/+0xC8`) and task/semaphore serialised; `saveRaw` is debug-only. No dual-write sequence is shown. | buffer/task engine + file output | product configuration | High | LOW | Everything in #1, plus buffer ownership under two write chains and whether a second output slot exists. |
| 7 | **UI / menu behaviour** | ~200 named drawer functions (`SetupMenu*Drawer`, `ViewMenu*`, `MenuTup_*`); menu structure data-driven, labels hardcoded; T-103 §8 MED, "large; start from one menu family". | UI/mode state machines | menu tables data-driven; labels and some flow hardcoded | High (bounded family: Low) | MED (study) / LOW (behaviour change) | The menu-table format and dispatch for one chosen family. |
| 8 | **Film-camera-mode restrictions** | Names only: `FilmCamMode*`, `ViewOsdMainDrawFilmCameraMode*`, `SetupMenuXhalf`, `SetupMenuContactSheet`, `FilmCamCfgMenuDrawer`. T-103 §8 LOW–MED: "likely hardcoded state machine + settings". No validated entry address. | UI/mode state machine + settings | likely hardcoded guards + settings | Medium | LOW–MED (T-103); LOW for behavioural change | The mode state machine itself: guards, state variable, and whether restrictions are single flag checks. |

**Why this order.** #1 is first because it is the only feature whose *capability* is evidenced at
instruction level (allocation, descriptor model, CDSP source classes) even though its *end-to-end*
use is unproven. #2–#4 are self-contained APP code with enumerable tables and no dependence on the
unresolved capture edge. #5 and #8 are resource- or seed-limited. #6 inherits #1's gap and adds a
contention question, so its readiness is lower than its product value. #7 is tractable only one menu
family at a time.

**Do not inflate the seed-level rows.** For #7 and #8 the evidence is function-name association, not
a traced control flow; for #5 it is selector plumbing, not filter mathematics; for #6 it is a buffer
pool that *can* hold both, not a demonstrated dual save.

---

## 3. Subsystem map

Entry points are quoted addresses (PROVISIONAL VA); "validated" means an independent validator
reproduced the bytes, not that runtime use is proven. Tools are T-104's existing capabilities, with
the investment number where the capability does not yet exist.

| Subsystem | Entry points | Data drivers | Offline tools that can study it |
|---|---|---|---|
| **Sensor / CDSP** | `__sensorDoFuncSnapExpBegin 0x400D8538` (`[0x400D8538,0x400D8A58)`); readout `0x400D7D20`; `sonyimx283_SensorRegCtrl 0x400D83A0`; cmdport `0x40119200`; CDSP task `0x40191958`; `yuvCbInit 0x401A27DC`; `YUV_CB 0x401A4384`; classifier `0x40641754`/`0x4064193C`; `cdspSnapRawCbProcess 0x40193FF8` | sensor-mode table `0x40AF2D00 + 0x14*idx`; mode descriptors `0x40D6CD8C…`; CDSP cbuf record stride `0x54`; CDSP state table `0x40D737B4`; **CDSP firmware itself is not in this slice** | `t087_scan.py store_sites` (MMIO peephole); T-104 #1 `locate`; #2 index; #3 shared core. No tool reaches CDSP firmware until the artifact exists. |
| **ISP / DIQ tuning** | raw/tuning handler `0x40193FF8` (`cdspSnapRawCbProcess`, iCatTune strings); `DIQ_FLSUH_SEM` setup `0x401A0C98`; WB strings `pre wb gain set`, `wb 12bit remap` | `A:\RO_RES\IQ\*` (`LSCIQ.BIN`, `BOOTLSC.BIN`), `COLDDATA.BIN`, DSP filter tables; values live in resource files, not APP | T-104 #4 resource classifier (in-place hashes/format class); #1 `locate` for the APP-side plumbing |
| **JPEG encode** | `jpgEncode 0x4016D110` (`[0x4016D110,0x4016D75C)`); wrappers `0x40199F84`/`0x4019A0AC`; codec slots `0x40F8203C`/`0x40F82044`, `BLX` at `0x4019A010`/`0x4019A128`; table `0x40D73350`, words `0x40D733A0–AC` = `0x305,0x385,0x4016D110`; sender `0x4016CADC → 0x40190784 → 0x4006993C` (event `0x385`) | 128-byte DQT tables copied in `0x4016D110`; runtime codec pointers; no in-image reader of `0x40D73350` shown | T-104 #2 index + #3 core for indirect-slot censuses; #1 `locate` for encoder vocabulary |
| **File / VFS output** | open `0x4001019C`, write `0x40010330`, close `0x40010294` (calls at `0x40169F74`/`0x4016AF18`/`0x4016AF24`); buffer `0x40F82094+0xC8`, length `+0xC4`; setup `0x401A0C98`, append `0x401A096C`; dispatcher `0x4053E898` (tag `0x401` at `+0x18`); RAW writer `0x4051F210`; dispatcher tag `0x401` branch | `D:\DCIM\…` path templates; FAT16 volumes A/B; allocation-by-name conventions; `ICAT0001.JPG` | `fat_parse.py` (metadata + `read_chain`, content not exposed); T-104 #4 for content class; #3 core for bounds-checked reads |
| **UI / mode state machines** | UI mode word `&0xF000 == 0x7000` path `0x405C88C4`; 36-entry `ldrls pc` dispatcher `0x40517B1C` (0 direct callers, T-095); `CaptureSequenceCB 0x404A5D34`; registration wrappers `0x404A5D74`/`0x404A5EAC`/`0x4060F61C`; generic setter `0x401AD970` (index 1 → `0x401AD9FC`) | menu tables, string pool, `UIDATA.BIN`, `TOUCH.BIN`, `BPVIDEO*.BIN`; object 0 at BSS `0x40E817F4` | T-104 #1 `locate`; #2 index (needed to bound ~200 drawers); #4 for UI resource formats |
| **Settings / calibration storage** | calibration entry and save chain `0x405DD4F0 → 0x405DAA2C → 0x40518C10 → 0x40125E4C → 0x4015B840` (third hop `0x40125E4C`); `SetupMenu*` / `ActLog_*` setters | `A:\RO_RES\COLDDATA.BIN`; `B:\USER_RES`; NVRAM defaults; settings model fields | T-104 #4 (hash/format in place — **no materialisation**); #2 index for setter→save-helper depth; `fat_parse.py` for metadata |
| **USB / loader** | init `0x401E024C`; state machine `0x401E1280`; EP0 drain `0x40056048`; `halusbBulkDataRx 0x40056798` (**drains EP3 OUT, Finding #46**); stub `0x401ED070`; `blx r4` `0x401ED154`; EP3-enable chain `0x401B9718 → 0x401B9320 → 0x400562D4/0x4005626C` | `USBUVC15.BIN`, `USBHIDE.TXT`, descriptor blobs; handoff record `0x3F00D000`; mode-4 personality table | `t092_xref.py`; T-104 #1/#2/#3; bounded `0xB34` search (T-102 O3, warm) |
| **Linux connectivity** | AMP boot `0x4000148C` (hook `[0x40000060]`); ATAG/mailbox `0x5FC04000`; default Linux entry `0x50008000` (base `0x50000000`) | zImage `[0x82C3D20,0x84C0D90)`; SquashFS `[0x86C3D20,0x8FD2820)`; rootfs `/etc` configs, `icatchtek_mount_root.sh`, `upgrade.conf`, `USB_CAM5000.ini` | **Present for unpack/reproduction (T-124, 2026-11-15):** `tests/t124-linux-rootfs.py` verifies source ranges/hashes, zlib-decompresses the kernel, invokes `unsquashfs`, and audits identity/NAND/update surfaces (186 checks). Higher-level config/resource parsers remain absent (T-104 #4); `linux_components.py` verifies the superblock only |

**Map limits.** The CDSP firmware (which actually performs Raw→YUV and produces the cbuf descriptor)
remains an artifact hole. T-124 closed the basic rootfs unpack/reproduction tooling hole; higher-level
config/resource parsers remain a separate tooling investment. Neither hole is reachable by more
untargeted APP disassembly.

---

## 4. Prioritised evidence gaps

Ranked by **(information gain × relevance to customization) / (cost × risk)**. All listed gaps are
offline and zero-device-risk; "risk" therefore means interpretive risk (false attribution, false
negative) and artifact risk, not hardware risk. A gap that cannot be attacked with held bytes is
ranked down even when its information gain is high.

| Rank | Gap | Gain × relevance | Cost × risk | Falsifiable test / exit |
|---|---|---|---|---|
| 1 | **`+0x148` raw-callback invoker and still-capture descriptor construction** | High × High. Decides F47's remaining fork: "allocated but never filled" vs "invoked in stills". | Low × Low (≤12 functions; indirect-target risk stated). | A named `BLX` through the fetched slot plus a descriptor built for still capture, **or** a bounded negative over BL/BLX-reg/word/LDR/ADR/MOVW that promotes the CDSP-artifact gap. |
| 2 | **Encoder→file-buffer bridge (H11)** | High × High. Touches every output feature: JPEG parameters, RAW+JPEG, metadata, any custom save. | Medium × Medium (codec slots are runtime pointers; 8-function core plus a bounded non-writer caller sample). | A demonstrated alias/value transfer from the encoder wrappers to `[0x40F82094+0xC4/+0xC8]`, or the precise unresolved pointer registration — no name-match substitution. |
| 3 | **CDSP-side descriptor producer** | High × High for RAW/ISP. The `desc+0x13` CFA byte and bit-mode argument have no APP producer; the second consumer only proves interpretation, not origin. | High × Medium. **Artifact class: the CDSP/ISP firmware image** (the component that writes cbuf descriptors). Candidate locations — a firmware blob inside the container's `firstburn`/FW1 region, or a DSP-named `.BIN` under `A:\RO_RES` — are **unverified**; no task should assume one. | Locate a CDSP firmware component and find the descriptor writer; if the bytes are not in the package, record the absence as the decisive negative and stop. |
| 4 | **IQ / calibration data location and format** | Medium–High × High. Required for film-sim parameters, DNG black level/LSC/CCM, and JPEG colour tables. | Medium × Low. Read-in-place classification; **materialising any file still needs separate owner approval**. | Classify `A:\RO_RES` (62 children), document ≥3 formats with one falsifiable field (e.g. a dimension pair that decodes the size); `COLDDATA.BIN` schema. |
| 5 | **Tooling: `locate` query + persisted function index** (T-104 #1–2, scoped) | Medium per query, multiplicative across all features. | Medium (S + L) × Low. | Reproduce T-024's ten entrypoints from their own strings with no hardcoded `SITES`; independently re-derive a sample of index entries; explicit "0 matches" vs "slice not loaded". |
| 6 | **Settings → persistence boundary** | Medium × High. A feature that toggles a setting may write NVRAM; the map is a safety prerequisite and a feature enabler. | Low–Medium × Low. | For each traced setter, either a save-helper call chain (depth stated) or evidence of RAM-only state; no attempt to write. |
| 7 | **Film-sim selector → resource record** | Medium × Medium. | Medium × Low, **blocked on #4**. | A selector-ID table entry that resolves to a resource record with a documented field; if values are not in the package, stop at the file identity. |
| 8 | **JPEG codec slot resolution** (`[0x40F8203C]`/`[0x40F82044]`) | Medium × Medium–High. | Medium × Medium (indirect writers may be outside the slice). | A writer of the slot with a code-shaped target, or a decisive "set outside this slice" — then the slot is an accepted unknown, not a claim. |

**Why #1 outranks #2 and #3.** It is the only gap where the whole cost is bounded by addresses already
in hand, the question is binary, and the answer changes what the anchor feature's status means. #2 is
larger and benefits from #5's attribution; #3 may not be answerable from the package at all.

**Why #3 is still ranked above data work.** If the descriptor producer is in the CDSP firmware, then
RAW fill requires that stage's cooperation and no amount of APP analysis changes it. That is the
single most consequential "outside the slice" fact for the anchor feature.

---

## 5. The three highest-value offline tasks for the next cycle

### (a) The `+0x148` invoker / still-capture raw-fill trace

**Question.** In the 2.00 APP slice, is the callback registered at object-0 field `+0x148`
(`ViewCB_RawData 0x4049F0C8`) invoked during still capture, and what descriptor does the invoker
construct (width, height, bit mode, CFA byte at `+0x13`)?

**Why it ranks first.** It converts Finding #47's open fork into a named edge or a decisive negative.
The evidence set is small and already located: setter `0x401AD970` index 1 → `0x401AD9FC`; wrappers
`0x404A5D74` (8 BL callers), `0x404A5EAC` (14), `0x4060F61C` (1); getter `0x40160778` (0 BL callers);
competing init loop `0x401605A0` (store at `0x401606D0`). T-105 explicitly names this as the single
best next experiment.

**Inputs.** APP slice + SHA-256 above; T-103 §§3.2/4; T-105 §§3.2–3.4; `scripts/disassembly/t103_lib.py`,
`t103_scan.py`, `t103_census.py`; object 0 BSS base `0x40E817F4` (data-flow target, not a call target).

**Bounded scope.** The getter, the init loop, the setter and its three wrappers, plus at most two
levels of callers and every `BLX rN` site in those windows; census classes: BL, BLX-imm, BLX-reg,
aligned word, LDR-literal (U=1 and U=0), ADR, MOVW/MOVT. **Out of scope:** CDSP firmware, the console
root dispatcher, any extraction, any execution. Budget: one task, ≤12 functions plus the bounded
census.

**Success criteria.** PASS: a named invoker (site + register provenance) and a constructed descriptor
whose fields match the callback's expectations, with evidence that the invoker is in the still-capture
task chain. FALSIFIED: a complete bounded negative — no invocation path in the APP, with the search
classes and blind spots stated — which makes the CDSP artifact the next dependency. INCONCLUSIVE:
only indirect registration with no resolvable producer; then stop and escalate rather than widen.

**Validator need.** Independent re-decode with own decoders, checking the `BLX` register sites and the
negative's scope; must explicitly separate "no static invoker" from "slice not loaded". A second
agent repeating the investigator's script is not validation.

---

### (b) The `locate` + function-index investment (T-104 items 1–2, scoped to 2.00)

**Question.** Can the repository answer "which functions mention this pattern, and who calls them" as
a reproducible query, against a hash-stamped, committed function index for the 2.00 APP — with
coverage stated rather than implied?

**Why it ranks second.** Every feature gap in §4 pays the same manual tax. T-104 measured the failure
points: no APP-wide annotated string index; attribution only through a hardcoded `SITES` list; no
persisted function index (`research/disassembly/function-index.md` has 6 rows; `ghidra/` is empty);
the offline heuristic finds 3,325 prologue-shaped words per MiB versus Ghidra's 29,031 procedures
over 14.9 MB (~2,042/MiB) — definitions that differ by ~63 % and cannot support a coverage claim.
Without this, "the only implementor" is unsayable for any feature.

**Inputs.** APP slice; `t081_lib.py` (self-tested A32 primitives); `t048_scan.py::iter_insns`;
`find_prologue` (three copies — consolidate, do not add a fourth); Ghidra 12.1.4 export settings as
documented (raw-binary, `ARM:LE:32:v7`, base `0x40000000`, `[0x40000000,0x40E38400)`). No new
extraction: **only 2.00 is materialised**; the 1.01/1.20/1.30 spans are DERIVED arithmetic and need
owner extraction approval before use.

**Bounded scope.** T-104 #1 (`locate`, S) and #2 (index, L) for 2.00 only. #3 (shared core) is the
minimum refactor needed to avoid a 37th loader — include its slice registry and decoders, not the
whole cleanup. Not #4, not #5. Defer multi-version and function-level cross-version diff.

**Success criteria.** `functions-2.00.json` regenerates deterministically from a documented command;
N randomly chosen entries (N ≥ 20) are independently re-derived from raw words; `locate '<regex>'`
reproduces T-024's ten entrypoint addresses from their own strings without hardcoded sites; the tool
distinguishes "0 matches" from "slice not loaded" (T-104 §7's silent-empty defect). A deliberately
broken parser or a wrong hash must fail loudly.

**Validator need.** Independent sample re-derivation and a negative-query test; confirm the index does
not claim completeness it cannot support, and that no coverage language ("only", "never") exceeds the
enumerated classes. Validator must not accept assertion counts as evidence.

---

### (c) Feature-subsystem deep-dive: the settings / mode-restriction data model

**Question.** Where do the camera's shooting and mode settings live, which setters persist to storage
(and at what call depth), and how are the film-camera-mode restrictions represented — a data table or
hardcoded guard logic?

**Why this pick, argued against the alternatives.** Four criteria, applied in order:

1. **Inside the approved slice.** Settings and mode code are APP code; the IQ/film-sim alternative
   ends at a resource file name because parameter values live outside the APP and T-104 #4 does not
   exist yet. Choosing IQ now would spend the cycle building a classifier before answering a feature
   question — tooling work disguised as a feature task.
2. **Needed by every other feature.** Any custom behaviour has to know whether a setting is a RAM
   field, an NVRAM record or a hardcoded guard. This is the shared data model behind #2, #4, #7, #8.
3. **Safety payoff without device contact.** The calibration chain
   `0x405DD4F0 → 0x405DAA2C → 0x40518C10 → 0x40125E4C → 0x4015B840` is the only known
   unconditional-save hazard (T-101 B.1). Whether menu settings reach that helper or a different one
   is exactly what this task must classify, separating "toggle in RAM" from "attempt a persistent
   write" before any experiment is proposed.
4. **Largest information gain per unit cost among seed-level areas.** Film-camera mode is currently
   names only. A bounded state-machine trace is cheap with existing tooling and yields a real
   behavioural map, unlike the UI/menu area (large, cosmetic-first) or RAW+JPEG (inherits #1).

**Inputs.** APP slice; strings and symbols `SetupMenu*`, `ActLog_*`, `SetupMenuReset*`,
`FilmCamMode*`, `ViewOsdMainDrawFilmCameraMode*`, `SetupMenuXhalf`, `SetupMenuContactSheet`,
`FilmCamCfgMenuDrawer`; mode-4/`0x7000` path `0x405C88C4`; dispatcher `0x40517B1C` (0 direct callers —
do not assume invocation); calibration save chain above; `A:\RO_RES\COLDDATA.BIN` **metadata only**
via `fat_parse.py`.

**Bounded scope.** One settings family (the `SetupMenuXhalf`/`ContactSheet` family) plus the
film-camera-mode guard family; ≤15 functions; record-field offsets and setter→save depth; no writes,
no extraction, no calibration entry. Explicitly exclude the whole menu tree and any UI drawing code.

**Success criteria.** A settings record schema (named fields with offsets, evidence per field); a
classified list of setters: RAM-only / save-helper (depth) / unknown; and a named representation of
the film-camera-mode restriction (guard flag, state variable, or table), each with instruction
evidence. A bounded negative on the guard family is an acceptable PASS if the scope is stated.

**Validator need.** Re-derive the field offsets and the save-call depth independently; confirm no
"persists" claim rests on a string or a function name; confirm no device or filesystem write occurred.

---

## 6. Deferred recovery investigations

The T-102 stop rule stands: O1–O4 were the entire offline scope for boot reversibility, and when each
returns PASS/FALSIFIED/INCONCLUSIVE that line ends. Under the revised mission they are dispositioned
as follows. **No item here is scheduled, and none is authorized to touch hardware.**

| Item | Status now | Why deferred | Reopen trigger |
|---|---|---|---|
| **Card-ISP caller/residency trace** (T-102 O1) | Not scheduled. Still the only offline question that distinguishes "resident recovery stage" from "shipped utility". | It serves H13, not customization; H13 is opportunistic and the answer changes no feature decision. | (i) An earlier-stage/first-stage artifact or a V50-class programmer document appears (T-102 E1); (ii) the owner authorizes a cold-recovery workstream; (iii) a feature task stumbles on a pre-main caller of the engine. |
| **Passive UART observation and hardware identification** | Not authorized, not scheduled. SoC/sensor identity remains PROVISIONAL (H2/H5); console pad UNKNOWN. | Physical, non-zero risk, and its value is H13 plausibility plus stage visibility — neither is on the feature critical path. | Owner approval of a Gate-2-class observation plan with a stated question; or a feature experiment that genuinely requires console/entry-stage visibility; or a hardware document that makes a specific pad/SoC identification testable. |
| **NAND readback** | Not authorized, not scheduled. | Physical procedure with its own approval and risk plan; a dump is a baseline, not a restore procedure (T-086 §6). | Only alongside an approved recovery/restore plan and explicit owner authorization; never as feature research. |
| **Manufacturer-documentation pursuit** (datasheets, NDA/SDK) | Paused. Public documentary routes are exhausted for H12/H13 (T-064/T-065). | Diminishing returns without a named document; no feature blocker is currently documentary **except** the CDSP/IQ formats (gap #3/#4). | A specific named document, part number or NDA channel is identified; or a feature task reaches a register/format question that only a vendor document can settle. |
| **EP3-enable trace** (`0x401B9718 → 0x401B9320 → 0x400562D4/0x4005626C`, `[0x10005000+0x8]`/`+0x300`) | **Reclassified as H12-supporting; kept warm, not scheduled.** Binding is CONFIRMED (Finding #46); enable is untraced (T-099). | Small, but only matters when an execution experiment is actually proposed; scheduling it now would be adjacency work. | A Gate-4 RAM-execution proposal is drafted (T-097), or the host-visible transfer path becomes the blocking question. |
| **`0xB34` container search** (component below `0x10000` taking `(start,len)`) | **Reclassified as H12-supporting; kept warm, not scheduled.** Shared precondition of both execution routes. | It moves no feature question and its absence is a decisive negative that can be recorded whenever needed. | A Gate-4 proposal is drafted, or a destination/coherency question becomes the only blocker; or another task surfaces a candidate sub-`0x10000` component. |
| **`vfsClose` L2 / FTL bounded survey** (T-102 O4) | **Dropped** for this cycle. | Risk accounting only; it moves no hypothesis grade and no feature. | An approved experiment includes a write path, or an unexplained persistence event occurs during an authorized run. |

**What has not changed.** H12 and H13 remain **UNKNOWN**; Finding #46 closed an endpoint binding, not
an execution chain; the T-102 residual-risk paragraph ("a volatile run with accepted risk") remains
the only honest label for any future run.

---

## 7. Safety posture

One section, no new investigation. Nothing below is re-argued; it is the standing frame.

- **The T-101 risk register stands.** The ranked blockers (no evidenced reload stage; one-shot trap
  and overwritten vectors; gate-word survival; `0xB34`/attributes; no provably safe destination; no
  device-enforced bound; delivery/enable/ordering; non-excludable persistent writes; no cold recovery;
  per-unit state) are unchanged by this roadmap.
- **Five predicates are not interchangeable:** *static feasibility* ≠ *operational feasibility* ≠
  *non-persistence* ≠ *reversibility* ≠ *independent recovery*. A feature that is statically
  representable may never run; a chain with no required write is not harmless; a volatile run is not
  reversible; and no run is independently recoverable on the current evidence.
- **No feature finding changes any authorization gate.** The T-097 gates (offline model, passive
  observation, non-mutating validation = not available, RAM PoC, replacement firmware = out of scope)
  remain exactly as written. Reading where a feature lives authorizes nothing.
- **No extraction, execution, flashing, or device write is proposed.** Extracted copies remain limited
  to the owner-approved 2.00 APP/UPD and zImage/SquashFS components within their recorded scopes; any
  further materialisation (including IQ resources) needs separate owner approval of input, output path
  and scope. No camera-flashing file, payload, or trigger file is designed here.
- **Negative results stay scoped.** "No caller in this image" means the enumerated classes over the
  A32 aligned slice, not a universal negative; indirect `BLX`, Thumb, computed addresses, runtime
  registration and out-of-slice stages are blind spots in every census quoted above.

---

## 8. Provenance, limitations, and what would change this roadmap

**Observed vs derived.** Every address, hash and count above is quoted from T-103/T-105, T-104,
T-102, T-097, T-086 or `findings/confirmed.md` items 17–22; this document re-derived none. The
rankings, the top-3 selection and the reclassification in §6 are **this document's judgement**, not
validated findings. The "feature work could supply a Gate-4 observable effect" sentence in §1 is a
speculative synergy, not a plan.

**Limitations.** Function windows remain prologue-bounded heuristics in the sources. The 2.00-only
scope is forced by materialisation: only one APP slice is approved. CDSP firmware and the Linux
rootfs now have a committed T-124 reproduction path, but not a higher-level schema/config parser.
Resource content is not readable with committed tooling, and reading it in place still stops at a
format class until the classifier exists.

**What would reorder this roadmap.** (i) Gap #1 returning a decisive negative → RAW's next step
becomes the CDSP artifact, and feature #1 drops in readiness; (ii) gap #3 finding a CDSP descriptor
writer → RAW becomes a tractable feature and #2/#6 rise; (iii) an earlier-stage artifact appearing →
H13 is re-opened and the deferred list is re-ranked; (iv) the resource classifier landing → film
simulations and IQ-dependent work rise above settings; (v) any owner decision to attempt a RAM-only
experiment → EP3-enable and `0xB34` move from warm to scheduled, with the full T-097 Gate-4 criteria.

