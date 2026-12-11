# T-376 — the review view's registration: the index multi-range fix and the L2 arm's direct film-sim draw

**Task:** XHF-611 (`T-376`), `disassembly-analyst`, STEP 1 and STEP 2 only (STEP 3 is a
separate delegation). **Date:** 2026-12-11. **Mode:** static, offline, read-only. No
camera/USB/live work, no build, no Linear write. The lead owns canonical grades and
Linear integration.

**Inputs (hash-verified in-script via `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL**, physical load UNKNOWN |
| Index (pre-fix) | `research/tooling/firmware-2.00-app-index.json` @ `67c828c`, SHA-256 `323f6ed0…b322a5` |
| Index (rebuilt) | same path, SHA-256 `4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9`, 16,233,947 B |
| Ghidra | 12.1.4 PUBLIC, headless, `raw-binary`, `ARM:LE:32:v7`, base `0x40000000`; new export SHA-256 `15b044ae…bc6810` |
| Tools | `xhalf.py` (loader/decoders), capstone 5.0.7 (second decoder), `FunctionIndex` |

**Scripts (committed):**

- `tests/t376_index_extents.py` — Step 1 gate + caller sweep. **Exit 0**; all structural
  checks pass.
- `tests/t376_review_registration.py` — Step 2 byte checks. **Exit 0**; 0 failures.
- Builder/doc changes: `scripts/analysis/build_index.py`, `scripts/analysis/xhalf.py`
  (`FunctionIndex` range support), `scripts/analysis/locate.py`, `scripts/analysis/INDEX.md`,
  `scripts/analysis/README.md`.

All ranges are `[start, end)`, end-exclusive. Addresses are image-local VAs.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| **STEP 1 — the D1 index blind spot** | Fixed: every Ghidra body range is recorded (`record.ranges`), and callers/callees/strings/containment/coverage are derived over all ranges. `by_addr(0x4041C984)` now resolves to `FUN_4041AB6C`; `FUN_404470BC` gains its caller. Coverage 38.47 % → **50.35 %**. | **CONFIRMED (tool + rebuilt artifact)** |
| **STEP 1 — the caller sweep** | 39 queries re-run; **18 changed**, 21 unchanged. All changes are listed in §1.5 for the lead's reconciliation. | **CONFIRMED (re-run output)** |
| **STEP 2 — the L2 arm's review draw** | The `MSG_KEY_L2` arm draws the sub-LCD film-sim icons by a **direct call**: `BL 0x405621D4` (`PB_DrawFilmSimuFilter`) @`0x4041CD7C`, with a **freshly zeroed local PB context**. The converter `FUN_40561F64` is gated on `[buf+0x1A0] == 0x29`; the buffer holds 0, so the gate fails and the static table selects **FSIM index 0 = `PRO.PNG` (Provia)**. **No `0x413B5B94` write, no `[node+0x20]` callback, no `SnapOneHold_Create` call is involved in this draw.** | bytes **CONFIRMED**; "this is the lever's draw" **UNKNOWN** (L2-vs-SNAP2 unresolved) |
| **STEP 2 — the 8 formerly-unindexed `0x413B5B94` sites** | Only 1 (`0x405690C4`) becomes contained after the fix (by the 42-range `FUN_404db31c`). The other 7 remain outside every indexed record — **Ghidra coverage, not the multi-range rule**. All 8 are enumerated: 2 default-node stores (`0x413CB274`), 3 fixed-node pushes (`0x413CAEAC`, `0x413CAD20`, a table-selected node), 2 link-advances, 1 generic setter. **None installs a code pointer at a node's `+0x20`.** | **CONFIRMED (bytes + disassembly of each block)** |
| **STEP 2 — SnapOneHold_Create** | 4 direct callers (index and raw agree: `FUN_40418888`, `FUN_40421250`, `FUN_404bb734`, `FUN_404db31c`; raw sites `0x404183B8`, `0x4041899C`, `0x40421D14`, `0x404BBF78`). The blind-spot caller `0x40421D14` is in `FUN_40421250`, now covered by the fixed index. It stores **no code pointer** (T-344 reproduced over its full extent). | **CONFIRMED** |
| **STEP 2 — the `[node+0x20]` installers that exist** | `0x404E3BAC` dispatches `[0x413B5B94]→[+0x20]→blx` (T-363). `0x405BE2DC` installs one of five callbacks at `[node+0x20]` (`0x405A7E98/0x4059F178/0x405A5454/0x405A5878/0x4059F110`) and dispatches it. **None of the five reaches `PB_DrawFilmSimuFilter`/`FUN_40561F64`/the FSIM drawer within one hop.** | **CONFIRMED-scoped (one hop)** |

**One sentence for the lead:** the review-style draw that F118 needs is not hidden behind a
runtime registration in the L2 arm — it is a direct `PB_DrawFilmSimuFilter(buf)` call whose
buf is a zeroed local context, so the converter never runs and the static table draws
Provia; the remaining uncertainty is whether the physical film lever produces the L2 message
or the SNAP2 message.

---

## 1. STEP 1 — the index multi-range fix

### 1.1 Why the index lost non-entry ranges

`build_index.py`'s embedded Ghidra exporter (`ExportFunctions.java`) already saw every
`AddressRange` of every `Function.getBody()`, but wrote only the range **containing the
entry** (`F_rangeStart`/`rangeEnd`) plus a `range_count` flag. The builder stored that one
range as `[va, end_va)` and used it for containment, edge attribution, strings and
coverage. Any call site in a second range of the same body therefore had no owner (or was
attributed nowhere), and a function whose call site lived there recorded **no caller**.

The live example (D1, T-375): `FUN_4041AB6C` is a 3-range dispatcher; its `MSG_KEY_L2` arm
is in the second range, and its `BL 0x404470BC` @`0x4041C984` had no index edge.

### 1.2 The fix (additive; record semantics kept)

- **Exporter:** emits one `R\t<entry>\t<range_start>\t<range_end>\t<index>` line per body
  range, before the existing `F` line (the `F` schema is unchanged).
- **Parser:** `parse_ghidra_export` attaches the `R` lines to their entry; an export without
  `R` lines falls back to the single entry range (old exports still parse).
- **Builder:** each range is truncated at the next Ghidra function entry inside it (the old
  rule, now per range; 0 truncations in this build). `record.ranges` lists every range,
  sorted, non-overlapping. `va`/`end_va`/`size` keep their old meaning: the entry and the
  **entry-containing** range. A validated seed that pins an explicit end stores that single
  validated extent and says so in `limitations`.
- **Derived data:** call sites are attributed via an interval index over **all** ranges;
  `callees`, `callers`, literal-pool strings (deduped, then the 8-cap), and the coverage
  union all use every range. `bl_sites_in_non_entry_ranges` counts the newly-attributed
  sites.
- **`xhalf.FunctionIndex`:** reads `ranges` (absent = `[[va,end_va)]`, so schema-1 files
  still load), validates each list (non-empty, sorted, non-overlapping, entry inside one
  range, `end_va` equal to that range's end), and `by_addr` resolves over the range list.
- **`locate.py`:** `func` prints the range count and every range; the "outside every
  indexed extent" error reads the coverage fraction from the index header instead of the
  hardcoded 38.5 %.

### 1.3 Rebuild and the D1 gate

Rebuilt from a **fresh** Ghidra 12.1.4 analysis (the T-108 export was not retained). The
analysis produced the same 27,683 procedures and the same entry ranges; the export SHA-256
is different (`15b044ae…` vs `9c201ad9…`), so non-entry ranges and therefore some edges
are not byte-identical to the old file. That is the documented Ghidra-layer variance; the
new header records the export it came from.

| Metric | Pre-fix (`323f6ed0…`) | Rebuilt (`4e66c224…`) |
|---|---|---|
| Records | 27,683 | 27,683 |
| Address ranges | 27,683 (one each) | **34,446** |
| Multi-range records | 0 | **4,347** (largest: 42 ranges) |
| Code bytes (union) | 5,736,433 (38.47 %) | **7,506,725 (50.35 %)** |
| Bytes in non-entry ranges | 0 | 1,770,292 |
| Direct call edges | 80,901 | **93,117** |
| Functions with ≥1 caller | 16,749 | **18,904** |
| BL/BLX sites attributed to non-entry ranges | 0 | 49,471 |
| BL/BLX sites outside every record | 125,216 | **75,745** |
| BL targets not an indexed entry | 64 | 66 |

`build_index.py --check --check-sample 40` → **CHECK PASS**.

D1 gate (`tests/t376_index_extents.py`, all PASS):

- word @`0x4041C984` = `0xEB00A9CC` → `BL 0x404470BC`;
- `by_addr(0x4041C984)` → `FUN_4041AB6C`, ranges
  `[0x4041AB6C,0x4041BB1C)`, `[0x4041BCBC,0x4041DC94)`, `[0x4041DE64,0x4041F874)`;
- `FUN_404470BC.callers = [0x4041AB6C]`; `FUN_4041AB6C.callees` contains `0x404470BC`;
- 40 multi-range records: callees re-derived from the raw slice over all ranges, 0
  mismatches; coverage union re-derived exactly.

### 1.4 What the fix does **not** fix

The fix addresses **multi-range bodies**, not **Ghidra coverage**. 49.65 % of the slice is
still inside no record. The T-370 slot census is the test: of its 8 formerly-unindexed
`0x413B5B94` store sites, **7 remain unindexed** after the fix; only `0x405690C4` is now
contained (by `FUN_404db31c`, whose body has 42 ranges — disassembler-confidence, not
validated, and a multi-range body can over-attribute a site to one function). Every
negative below is therefore scoped to "outside/inside the index", not "not code".

### 1.5 The caller sweep (the owner's requirement)

Every caller query the lever-bug analyses relied on, re-run over the rebuilt index:
`tests/t376_index_extents.py`, section 5. "Pre" is the committed pre-fix index result;
"raw" is the whole-slice direct `BL`/`BLX(imm)` site count (a site count, not a function
count). **18 changed:**

| Query | Pre → new (index callers) | Added function(s) | Source of the prior claim |
|---|---|---|---|
| `FUN_404470BC` | 0 → 1 | `FUN_4041AB6C` | T-375 §1.2 / T-374 "0 direct callers" |
| `FUN_4041AB6C` | 3 → 4 | `FUN_40422f28` | T-375 §1.2 |
| `SnapOneHold_Create 0x404A04F8` | 3 → 4 | `FUN_404db31c` | T-342 §2.4 / T-343 §3.3 |
| `PlaybackOsdMainDrawIconFilmFilterType 0x40508FB0` | 0 → 1 | `FUN_4066c888` | T-340 §3.2 |
| **`PB_DrawFilmSimuFilter 0x405621D4`** | **2 → 3** | **`FUN_4041AB6C`** | **T-343/T-345 (the call sites)** |
| `FUN_401FF9D4` (layer setter) | 572 → 586 | 14 (incl. `0x402294d4`, `0x4066c888`) | T-343 §3.2 |
| `FUN_4041F930` (main key handler) | 0 → 2 | itself + `FUN_40421250` | T-342 §2.3 |
| `FUN_405E2954` (Silego I/O) | 0 → 1 | `FUN_405e2a44` | T-342 §2.1 |
| `FSIM drawer 0x402294D4` | 1 → 2 | `FUN_4066c888` | T-370 §2.3 |
| `FUN_404BB734` | 1 → 2 | `FUN_40400d50` | T-344 §4 |
| `thunk_FUN_40536fac 0x4055D394` | 2 → 3 | `FUN_4041AB6C` | T-375 §1.4 |
| `FUN_404AB454` | 226 → 245 | 19 | T-375 §1.4 |
| `FUN_4049F640` | 9 → 10 | `FUN_4041AB6C` | T-375 §1.4 |
| `FUN_4049F690` | 6 → 7 | `FUN_404db500` | T-375 §1.4 |
| `posix_open 0x4002ED9C` | 9 → 10 | `FUN_400315d4` | T-375 §1.3 |
| `FUN_40232FC8` | 6 → 7 | `FUN_4067d620` | T-375 §1.3 |
| `vfs_open_like 0x4001019C` | 59 → 65 | 6 | T-375 §1.3 |
| `FUN_405E2A44` (UVC handler) | 0 → 1 | `FUN_40400d50` | T-342 §2.1 |

**Unchanged (21):** `FUN_404E3C80` (2), `FUN_404E4114` (2), `FUN_404E66B4` (1),
`FUN_4022A5A4` (2), `FUN_4043B580` (1), `FUN_40561F64` (2), `FUN_404E3BAC` (**0**, only a
stored table pointer), `FUN_40537770` (1), `FUN_404E05DC` (0), `FUN_404B1538` (0),
`FUN_404B7A5C` (0), `FUN_404B3B60` (1), `FUN_4055E304` (3), `FUN_4054547C` (5),
`FUN_40536FAC` (2), `FUN_4005C5F4` (5), `FUN_40446F84` (2), `View_RegisterVideoRAWCB`
(0), `raw_file_writer` (0), `ViewCB_RawData` (0), `snapBufRawAlloc` (0).

**What the changed set means (for the lead to reconcile; not graded here):**

- The **D1 class is real and was load-bearing**: the L2 arm was invisible as a caller of
  *three* lever-chain functions (`FUN_404470BC`, `PB_DrawFilmSimuFilter`, `FUN_4049F640`)
  and as a caller of the thunk.
- **`PB_DrawFilmSimuFilter` gaining `FUN_4041AB6C`** is the one that matters: it ties the
  L2 view/message dispatcher to the playback film-sim draw, and §2 shows the exact call.
- `SnapOneHold_Create`'s fourth caller is a 42-range Ghidra group; the *raw* fourth site
  (`0x40421D14`) is in `FUN_40421250`, so the call graph now agrees with the slice even
  though the two agree on the count for different reasons.
- Two prior "static callers" prose entries were partly wrong for the old index:
  `PlaybackOsdMainDrawIconFilmFilterType` (reported `0x405622A4` + `0x4066F104`; the index
  records the containing entry `FUN_4066c888`, and the old index had 0 because the site was
  outside its entry range) and `ViewOsdSubDrawFilmSimulatio` (report "one direct caller" is
  unchanged at 1).
- **Unchanged negatives that still stand:** the four raw-capture functions kept 0
  callers; `FUN_404E3BAC` (the `[0x413B5B94]` dispatcher) still has 0 direct callers,
  consistent with its being reached through the 27-entry table's element 0 only.

### 1.6 BFS re-runs (T-375's claims)

Indexed direct-`BL` closure, depth 8, thunk-follow:

| Root set | Visited (new) | T-375 | `SnapOneHold_Create` in set? | `PB_DrawFilmSimuFilter` in set? |
|---|---|---|---|---|
| L2 post-orchestrator (`0x4055D394`, `0x40536FAC`, `0x404AB454`, `0x4049F640`, `0x4049F690`) | 27 | 20+4 (per-subtree) | **not in** | not in |
| SNAP2 (`0x4000CC48`, `0x4015BBB0`, `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C`) | 239 | 193 | **not in** | not in |
| `PB_DrawFilmSimuFilter` | 19 | — | not in | root |

The T-375 conclusion survives the fixed index: **neither candidate chain reaches
`SnapOneHold_Create` or `PB_DrawFilmSimuFilter` through the indexed direct graph from its
roots** — but the L2 *arm itself* (not its later callees) calls both the orchestrator and
the draw, which is exactly why the arm, not the BFS roots, is the place to look (§2).

### 1.7 Known collateral: three historical validation tests pin the old index

Three sealed validator tests assert the **old** index's numbers/schema. They fail against
the rebuilt index by construction; I did not edit them (other tasks' files). They pin the
tool's output, not a firmware claim, so the lead can decide whether to re-baseline them:

| Test | Fails | Why |
|---|---|---|
| `tests/t110-validate.py` | **5** | `IDX-01a` entry-range union `5,736,433` vs header `7,506,725`; `IDX-01b` fraction `0.384725`; `IDX-02a` old edge count `80,901`; `IDX-09` "4,508 records" (the header's 4,508 was *dropped strings*, not records); `DOC-01a` hardcoded old index SHA |
| `tests/t373_independent_verify.py` | **2** | `Q1 unindexed stores` (8 → 7: `0x405690C4` is now contained) and `Q1 distinct indexed functions` |
| `tests/t273-ptp-allocnode-validation.py` | 1 (by inspection, not re-run) | line 779 asserts `code_fraction == 0.384725` |

`scripts/analysis/locate.py`'s hardcoded 38.5 % message and `README.md`'s coverage notes
were updated (mechanical doc sync, not another agent's report).

---

## 2. STEP 2 — the L2 arm's sub-LCD film-sim draw

### 2.1 The arm

`FUN_4041AB6C` (entry `0x4041AB6C`, `push {r4-r8,lr}` = `0xE92D41F0`, `sub sp,#0x2F8`
@`0x4041AB74`) dispatches on a message id. Its `MSG_KEY_L2` arm is entered from
`beq 0x4041C8CC` @`0x4041ABFC` (word `0x0A000732`; the message is `0xF0000015` per T-375)
and ends at `b 0x4041F86C` @`0x4041D08C` (`0xEA0009F6`). The arm logs:

- `0x40B92E9F` `"MSG_KEY_L2 "`,
- `0x40B92EAC` `"** enter L2 when storing"`,
- `0x40B92EC6` `"bL2Available: %d"`,
- `0x40B9107C` `"LED_TurnOnMediaAccess(%u)"`.

The arm is inside the function's **second** range `[0x4041BCBC, 0x4041DC94)` (the D1
range). Facts, all re-read by `tests/t376_review_registration.py`:

| Step | Bytes | Meaning |
|---|---|---|
| `0x4041C984` | `0xEB00A9CC` → `0x404470BC` | open/parse the stored image (`FUN_404470BC`) |
| `0x4041C98C` | `strb r0,[r5,#0x9D]` | store its result into `*(0x40D65424)+0x9D` |
| `0x4041CCD4` | `BL 0x4044ADB0` | `ViewClearMainOSD` |
| `0x4041CD00` | `beq 0x4041D050` | skip the icon draw if `[+0x9D] == 0` |
| `0x4041CD10` | `BL 0x40447AD8` | early-out check |
| `0x4041CD28-34` | `mov r1,r6` (r6=0) / `mov r2,#0x1AC` / `add r0,sp,#0x14C` / `BL 0x4000CDF0` | **memset(sp+0x14C, 0, 0x1AC)** |
| `0x4041CD38-4C` | `ldr r1,[r5]` / `add r0,r2,#0xDE` / `add r1,r1,#0xCA` / `mov r2,#0x1E` / `BL 0x40008B8C` | **memcpy(sp+0x22A, *(0x40D65424)+0xCA, 0x1E)** |
| `0x4041CD50-58` | `mov r2,#5; strb r2,[r3,#0x886]` | set the global draw-state byte to 5 (saved in r7, restored at `0x4041CD88`) |
| `0x4041CD5C-70` | `BL 0x402294C0`, `BL 0x402294B0` | OSD draw begin |
| `0x4041CD74-7C` | `add r1,sp,#0x14C`; `mov r0,#1`; **`BL 0x405621D4`** | **the sub-LCD film-sim draw** |
| `0x4041CD80-90` | `BL 0x402294B0`, restore `[+0x886]`, `BL 0x4020A164` | draw end / state restore |

`0x405621D4`'s own log string is `"PB_DrawFilmSimuFilter"` (`0x40BD599E`, loaded as
`r5+0x1A` with `r5 = 0x40BD5984` at `0x405621F4`). The function is
`PB_DrawFilmSimuFilter(eEnterMode, pb_ctx)`; the log prints `eEnterMode` (here 1).

### 2.2 Why the draw is Provia — the `[buf+0x1A0] == 0x29` gate

`PB_DrawFilmSimuFilter` (`0x405621D4`) takes the context in `r1` (`r6`), logs, and
(`r4 != 0`) calls the converter `FUN_40561F64(r6)` @`0x40562214`. The converter's first
three words are the gate:

```
0x40561F64  E5D031A0  ldrb r3,[r0,#0x1A0]
0x40561F68  E3530029  cmp  r3,#0x29
0x40561F6C  112FFF1E  bxne lr              ; not the "unconverted" sentinel -> return
```

When the gate passes, it reads the PB info through `*(0x40E0F514+8)` = `*(0x40E0F51C)`
(pool `0x405621C8 = 0x40E0F514`), checks `[pb+0x48]`, then maps the tag-`0x1401`
bitfield `[pb+6]` (early arms) or `[pb+0x5E]` (the film-sim value F118 located) to an index
`0..0x28` and stores it at `[r0+0x1A0]` (`0x405621C0`).

`PB_DrawFilmSimuFilter` then reads `[r6+0x1A0]` (`0x4056221C`), rejects `> 0x28`
(`cmp r1,#0x28; pophi` @`0x40562230/34`), indexes the static byte table `0x40BD5984`,
and tail-branches to the FSIM drawer `0x402294D4` (`b` @`0x4056226C`) when
`table[0xFD+i] != 0`, with the icon index `table[0x82+i]` in `r1`.

For the L2 arm's buffer, **`i = 0`**:

- the buffer was just memset to 0, so `[buf+0x1A0] = 0`;
- the 0x1E-byte copy lands at `buf+0xDE..0xFC`, so it cannot set `+0x1A0`;
- the arm contains **no `mov #0x29`** and **no store with displacement 0x1A0** (or
  0x2EC) at all (word scan over `[0x4041C8CC, 0x4041D08C)`);
- `table[0xFD+0] = 1` (drawer selector: FSIM) and `table[0x82+0] = 0` (icon index 0);
  T-370 §2.3 established index 0 = `A:\RO_RES\PNG\FIC\FSIM\PRO.PNG` (Provia).

So the arm's draw **cannot** show the photo's film sim: the converter is skipped because
the local context was never marked with the `0x29` sentinel, and the table's index 0
draws the Provia icon. That is F118's symptom, produced by a **direct** call.

**Alternative interpretations considered.**

1. `0x29` could be a *display mode* rather than an "unconverted" sentinel. Either way the
   local buffer holds 0, the converter returns early, and index 0 is used; the observable
   consequence is identical.
2. The local context could be deliberate (a "no film sim" draw) rather than a bug. The
   fact that the function copies 0x1E bytes into the context but the only field it reads
   is `+0x1A0` (unset) is evidence of an oversight, but intent is **UNKNOWN**. What is
   **CONFIRMED** is the value flow and the resulting icon.
3. The arm might be normal playback rather than the physical lever: the L2 message →
   physical lever mapping is a device property (T-342). If the lever produces
   `MSG_KEY_SNAP2` instead, this is the playback draw and the lever's own draw is
   elsewhere (see §3.D and the next experiment). **UNKNOWN**, not resolved here.
4. `FUN_40561F64` reads `*(0x40E0F51C)`; T-342 §4 calls that the video parser slot and
   `0x40E0F520` the still dump slot. F118/T-343 place the still photo's functional
   `usFilmSimulationMode` at `*(0x40E0F51C)+0x5E`, so the converter's source is the one
   F118 located; the still-vs-video naming tension is T-342's, not this report's.

### 2.3 The registration hypothesis for this arm — scoped negative

Over the whole arm `[0x4041C8CC, 0x4041D08C)` (raw word scan + branch-target scan):

- **no** raw word equals `0x413B5B94` and **no** `MOVW/MOVT` pair builds it;
- **no** `BL`/`BLX` targets `SnapOneHold_Create 0x404A04F8`;
- **no** `BL`/`BLX` targets the `[node+0x20]` dispatcher `FUN_404E3BAC`;
- **no** store with a node-relative `+0x20` displacement.

So the L2 arm's draw is **not** installed through the review descriptor; it is a direct
call with its own local context. T-344's "the lever-review FSIM draw is runtime-registered"
is **not** true of this path. Whether it is the lever path is the open question.

---

## 3. STEP 2 — the other two targets

### 3.A The 8 formerly-unindexed `0x413B5B94` store sites

The census is T-370's (`tests/t370_writers.py`, 68 stores). The 8 sites that were outside
the old index, with their context re-derived by disassembly (`[start,end)` = the enclosing
block; "entry" is the nearest prologue):

| Store site | Stored value / operation | Enclosing entry (new index) |
|---|---|---|
| `0x40451514` | `str r0,[r3,#8]` with `r3 = 0x413B5B8C`; `r0` from `[r3+r1*4]` (table-selected node), then `ldrh r1,[r0,#8]` | unindexed (leaf starting `0x40451500`, after a pool word) |
| `0x4046A5F0` | `r2 = *slot; r2 = [r2,#0x14]; *slot = r2` (advance) | unindexed (`FUN_4046A3A4` by prologue) |
| `0x4046A63C` | `r3 = (*slot)->[+0x14]; r3->[+8] = 1; *slot = r3` (advance + flag) | unindexed (`FUN_4046A3A4`) |
| `0x405690C4` | `*slot = 0x413CAEAC` (fixed node; `ldr r2,=0x413CAEAC` @`0x405690B8`) | **`FUN_404db31c`** (42 ranges) |
| `0x405BA8F0` | `*slot = r1` (generic setter; also compares with `0x413CAF04`) | unindexed (`FUN_405BA8D0`) |
| `0x405BCE48` | `*slot = 0x413CB274` (default node) | unindexed (`FUN_405BCDC8`) |
| `0x405BD4C4` | `*slot = 0x413CB274` (default node) | unindexed (`FUN_405BD440`) |
| `0x405C387C` | `*slot = r6`, `r6 = 0x413CAD20` (`ldr r6,=0x413CAD20` @`0x405C3828`) | unindexed (`FUN_405C36B4`) |

None of these stores a code pointer at a node's `+0x20`; their destinations are the slot
itself or the slot's `+8` (`0x413B5B8C` base). The two default-node stores are T-370's;
the two advances are T-370's; the three pushes install **fixed BSS nodes**, not a
review-specific descriptor. The fixed nodes are shared by many views
(`0x413CAEAC` has 7 literal load sites across `0x4056xxxx`/`0x405Bxxxx`/`0x405Cxxxx`;
`0x413CAD20` has 15), so none of them is evidence of a review-only registration.

### 3.B SnapOneHold_Create's callers

- **Index callers (4):** `FUN_40418888`, `FUN_40421250`, `FUN_404bb734`, `FUN_404db31c`.
- **Raw BL/BLX(imm) sites (4):** `0x404183B8` (inside `FUN_404db31c` — range
  `[0x404181D8,0x40418824)`, one of its 42 ranges), `0x4041899C` (`FUN_40418888`),
  `0x40421D14` (`FUN_40421250`), `0x404BBF78` (`FUN_404bb734`). The two sets map
  one-for-one: the fixed index's `FUN_404db31c` edge is exactly the raw `0x404183B8` site,
  which the old index could not attribute.
- `0x40421D14` is **the blind-spot caller T-375 could not see**: it lies in the second
  range of `FUN_40421250`, which the old index did not cover. It is in the `SNAP1`/view
  code (the surrounding log strings are `"SNAP1 2"` @`0x40B93759`,
  `"#S#SnapOneHold_Create#N#"` @`0x40B93761`, `"#E#SnapOneHold_Create#N#"` @`0x40B9377A`).
- **T-344 reproduced:** over the full extent `[0x404A04F8, 0x404A08B8)`, no store's value
  register is a literal code pointer. The constructor stores no callback; any callback on
  the created view is installed by a callee or the view framework, not by the constructor
  or these four callers.

### 3.C The `[node+0x20]` installers that do exist

Three dispatch/installation mechanisms are confirmed statically:

1. **`FUN_404E3BAC`** (T-363): `ldr r3,[r2,#0x20]` @`0x404E3BFC`, `blx r3` @`0x404E3C08`,
   with `r2 = [0x413B5B94]`. 0 direct callers (it is reached through the 27-entry table's
   element 0).
2. **`FUN_405BE2DC`** (new here): stores a callback at `[node+0x20]` (word `0xE5832020` at
   `0x405BE308` and `0x405BE364`) chosen from `{0x4059F110, 0x405A5454, 0x405A5878,
   0x405A7E98, 0x4059F178}` by the return of `0x40547880` (1/2/3), writes
   `[node+0x18] = 0x413B6D70`, `[node+0x14] = 0x413CAEAC`, `[node+8] = 1`, then
   `ldr r3,[node+0x20]; blx r3` @`0x405BE398/9C`.
3. **`0x405BE2C4`**: `[0x413CAF70 + 0x20] -> blx` (a fixed element object).

One-hop check: **none** of the five view callbacks in (2) calls `PB_DrawFilmSimuFilter
0x405621D4`, `FUN_40561F64`, the FSIM drawer `0x402294D4`, or
`PlaybackOsdMainDrawIconFilmFilterType 0x40508FB0` directly (their one-level callee sets
are OSD text/geometry helpers, `0x404ADC9C`, `0x404AF204`, `0x401FF9D4`,
`0x4055C2D4`, `0x402A4458`, …). A deeper closure is not claimed. So the view framework's
`[node+0x20]` callbacks are OSD screen draws, and the film-sim icon draw is not installed
as one of them within one hop.

### 3.D Scoped negatives (exact searched ranges, patterns, tools)

| Negative | Scope | Blind spots |
|---|---|---|
| No store to `0x413B5B94` in the L2 arm | raw aligned words over `[0x4041C8CC,0x4041D08C)`; `MOVW/MOVT` pair scan; capstone | computed bases from callees; other instruction modes; other stages |
| No `BL`/`BLX` to `SnapOneHold_Create` / `FUN_404E3BAC` in the arm | same range, `xhalf.branch_target` + capstone cross-check | `BX`/`BLX Rn`; table dispatch; runtime pointers |
| No `[node+0x20]` code-pointer install at the 8 `0x413B5B94` sites | disassembly of each store's block; store displacement check | code where Ghidra created no function (7 of the 8 sites) is read by hand only for the store's block, not its whole function |
| SnapOneHold_Create stores no code pointer | full extent `[0x404A04F8,0x404A08B8)`, literal-load→store lookback | `MOVW/MOVT`; computed code addresses; block copies of a template |
| The five `[node+0x20]` view callbacks do not reach the FSIM draw | one hop (`0x400` bytes each, direct `BL`/`BLX`/`B` targets) | deeper than one hop; indirect calls |

---

## 4. Self-check

1. **Bytes/operands/ranges.** Every asserted word is re-read by
   `tests/t376_review_registration.py` (`0x0A000732`, `0xEA0009F6`, `0xEB00A9CC`,
   `0xEB051514`, `0xE92D41F0`, `0xE24DDFBE`, `0xE5D031A0`, `0xE3530029`, `0x112FFF1E`,
   `0xE3510028`, `0xE5923020`, `0xE12FFF33`, `0xE5832020`, `0xE5933020`) and the table
   bytes are read from the slice. Ranges are `[start,end)`; the L2 arm's end is
   `0x4041D08C`, and the function's third range ends at `0x4041F874`.
2. **Branch/CFG.** The arm entry (`beq` @`0x4041ABFC`) and end (`b` @`0x4041D08C`) are
   branch-target-checked; the draw block is straight-line from `0x4041CCD4`; the
   predecessors of `0x4041CCD4` are all inside `[0x4041CBE4,0x4041CCC8]` (whole-slice
   branch scan), so the draw is not shared with another case.
3. **Value/length flow.** `memset` length `0x1AC` (rotated immediate `0xE3A02F6B`),
   destination `sp+0x14C`, frame `0x2F8` → `+0x1A0` = `sp+0x2EC` inside the frame; the
   copy is 0x1E bytes at `+0xDE`, which cannot reach `+0x1A0`; no `0x29` write in the arm.
   The runtime pointer `*(0x40E0F51C)` is a **pointer slot's target**, not a static
   address; the converter's source is that runtime PB info, not the local buffer.
4. **Alternative interpretation.** The mode-vs-sentinel semantics of `0x29`, the
   intentional-vs-oversight reading of the local context, and the L2-vs-SNAP2 lever
   identity are all stated; the icon outcome does not depend on the first two.
5. **Label fit.** CONFIRMED is used for re-read bytes, the value flow and the rebuilt
   tool; the lever identity and intent are UNKNOWN; every negative is scoped to the listed
   ranges/classes/tools.

---

## 5. Handoff

**Grades proposed (lead promotes):**

| Claim | Grade |
|---|---|
| C376-1: The index records every Ghidra body range; containment/edges/strings/coverage are over all ranges; D1 resolves. | **CONFIRMED** |
| C376-2: 18 of 39 re-run caller queries changed; the changed set is listed with added functions. | **CONFIRMED** |
| C376-3: The L2 arm draws the sub-LCD film sim by a direct `PB_DrawFilmSimuFilter` call @`0x4041CD7C` with a zeroed local context; the `[+0x1A0]==0x29` gate fails; table index 0 = PRO.PNG. | **CONFIRMED (bytes + value flow)** |
| C376-4: The L2 arm writes no `0x413B5B94`, calls no `SnapOneHold_Create`, installs no `[node+0x20]` callback. | **CONFIRMED-scoped** |
| C376-5: The 8 formerly-unindexed slot stores are 2 default-node, 3 fixed-node pushes, 2 advances, 1 setter; none installs `+0x20`. | **CONFIRMED** |
| C376-6: `SnapOneHold_Create` has 4 direct callers; the blind-spot site `0x40421D14` is in `FUN_40421250`; it stores no code pointer. | **CONFIRMED** |
| C376-7: The view framework's `[node+0x20]` callbacks are OSD draws and do not reach the FSIM draw within one hop. | **CONFIRMED-scoped (one hop)** |
| C376-8: "The L2 arm is the physical film lever's review." | **UNKNOWN** (device property; unchanged) |

**What changed for the lead / to reconcile:**

- **T-344 C344-5** ("the lever-review FSIM draw is runtime-registered"): narrowed for the
  L2 path — that path's draw is direct. It remains possible for the SNAP2 path.
- **T-375 D1**: fixed in the tool and the artifact; the design's "0 direct callers" is now
  a resolved edge. The design's IMPOSSIBLE-LEANING verdict is not re-graded here.
- **T-342** "SnapOneHold_Create 3 callers" → 4; **T-340**'s
  `PlaybackOsdMainDrawIconFilmFilterType` caller wording is index-containment-dependent.
- **T-273's validator test** pins the old 0.384725 coverage and will fail against the new
  index (see §1.7). Not edited.
- If the lead wants to act on C376-3, the fix shape is *not* a callback swap: the L2 arm
  could pass the real PB context (or set the `0x29` sentinel in the local context) before
  `BL 0x405621D4`. That is a modification proposal for a separate, owner-gated task; this
  report only names the site and the mechanism.

**Single best next experiment (cheap, static):** extend the fixed-index BFS to depth 8
from (a) `0x4044520C` (the SNAP2 arm's `DrawPreviewInfo`) and (b) the five
`[node+0x20]` callbacks, looking for `0x405621D4` / `0x40561F64` / `0x402294D4`. That
decides whether the SNAP2 (lever-candidate) path reaches the **same** `PB_DrawFilmSimuFilter`
— in which case one fix at `FUN_40561F64`'s caller context covers both candidate chains —
or a different draw, which would need its own call site. If that is negative, the free
manual discriminator (T-344 §6(ii)) remains the next step; a live read is not needed to
test the L2 mechanism.

*Offline, read-only. The lead owns canonical grades and the Linear record.*

---

# 6. Follow-up (2026-12-11, after the STEP-3 diff landed): the SNAP2 closure, the "table" lead, and the complete candidate set

**Task continuation under XHF-611.** Same slice, index and tooling as §1–§5; new script
`tests/t376-followup_candidates.py` (exit 0, 0 failures; every cited word re-read).
Reproduce with `.venv/bin/python3 tests/t376-followup_candidates.py`. The diff agent's
report `research/disassembly/T-376-diff-side-angle.md` @ `131ed42` is the input for Q2;
its claims are cited, not assumed.

## 6.0 Verdicts

| Q | Answer | Grade |
|---|---|---|
| **1. Does the SNAP2 candidate reach the SAME draw?** | **No, in the direct branch graph.** Depth-8 closure from `0x4044520C` (`DrawPreviewInfo`) = 31 functions; from the SNAP2 arm roots = 264; from each of the five `[node+0x20]` callbacks = 297–325; from `SnapOneHold_Create` = 471. **None contains `PB_DrawFilmSimuFilter 0x405621D4`, `FUN_40561F64`, the FSIM drawer `0x402294D4`, `FilmFilterSubLcdDrawer 0x4022AAFC`, or the sub-LCD selector `0x4022A5A4`.** The L2 arm reaches `PB_DrawFilmSimuFilter` only because it calls it **directly** (`BL` @`0x4041CD7C`), not through a BFS. | **CONFIRMED-scoped** (direct B/BL/BLX-imm/Bcond to exact entries, depth 8; indirect/computed/data-installed callbacks are blind spots) |
| **2. Is `0x4020F100…` a 4-word-stride pointer table, and is `0x4020F168` the registration?** | **The region is not a table — it is `FUN_4020E240`'s literal pool.** 104 `LDR`-literal sites inside `[0x4020E240,0x4020F0F8)` read slots in `[0x4020F0F8,0x4020F238)`; no word anywhere equals `0x4020F100`, no `ADR` targets the region, and `0x4020F168` is loaded by `ldr r2,[pc,#0x990]` @`0x4020E7D0`. **But the registration is real**: the loaded pointer is stored into a fixed BSS view node at `str r2,[r4,#0x5DC]` @`0x4020E7D8` (node base `0x412C3708`, field `0x412C3728`). | **CONFIRMED bytes** |
| **2b. Does the chain reach the FSIM draw, and from which value source?** | **Yes, the same FSIM drawer — from a different value source.** `FUN_4022AAFC` → `FUN_4022A5A4` reads `psViewEffect` (`0x40D65418`): `[+9]` (`nMenuFilmFilter`) = 0 → `[+6]` (`nFilmSimulationSelect`) switch 0..9 → tail `0x402294D4` (FSIM); `[+9]` = 1 → `[+7]` (`nXFilterSelect`) map `0x10..0x23` → tail `0x402298E0` (FT1); else → `0x4022A338`. **No `FUN_40561F64`, no `[buf+0x1A0]` gate, no zeroed local buffer.** Selector index 0 → FSIM index 0 = `PRO.PNG` (Provia). | **CONFIRMED bytes; "this is the review's draw" UNKNOWN** |
| **3. The complete candidate set** | Five candidates can produce a Provia sub-LCD icon on some path; only one (A) is evidenced on a review-style path, and its lever identity remains UNKNOWN. Two are the same live-config drawer installed at `[node+0x20]` of film-menu nodes. See §6.3. | per-row |

## 6.1 Q1 — the SNAP2 and `[node+0x20]` closures (depth 8)

**Method.** Direct branch graph over the whole slice: every A32 `B`/`BL`/`BLX(imm)`/
conditional-branch word (`xhalf.branch_target`) whose target is an **exact** indexed entry,
attributed to the containing record (`by_addr`), then BFS depth 8. This is stronger than
the index's `callees` field (which is BL/BLX only) and is stated as such. 23,288 functions
have ≥1 such edge.

| Root(s) | Visited | Any of the five targets? |
|---|---|---|
| `0x4044520C` (`DrawPreviewInfo`, the SNAP2 arm's call) | 31 | **none** |
| SNAP2 arm roots (`0x4000CC48`, `0x4015BBB0`, `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C`) | 264 | **none** |
| `SnapOneHold_Create 0x404A04F8` | 471 | **none** |
| `0x4059F110` | 325 | **none** |
| `0x405A5454` | 297 | **none** |
| `0x405A5878` | 297 | **none** |
| `0x405A7E98` | 297 | **none** |
| `0x4059F178` | 325 | **none** |

Targets: `0x405621D4` (`PB_DrawFilmSimuFilter`), `0x40561F64` (converter), `0x402294D4`
(FSIM drawer), `0x4022AAFC` (`FilmFilterSubLcdDrawer`), `0x4022A5A4` (sub-LCD selector).
The SNAP2 arm does call `DrawPreviewInfo` (`BL 0x4044520C` @`0x404204CC`), but that
function's closure is a preview-info/OSD path, not the film drawers.

**Interpretation.** If the physical lever produces `MSG_KEY_SNAP2`, the held bytes give no
direct path from that arm to the same film-sim draw as the L2 arm. The L2 arm's draw is a
**direct call inside the arm**, so a BFS from the arm's *roots* would also miss it — the
result above is about the SNAP2 side, not a claim that the two arms are identical.
**Scoped negative:** no direct branch path at depth 8; a data-installed callback inside the
SNAP2 view (the very mechanism §6.2 finds for the menu nodes) would not appear. This is
exactly why Q2 matters.

## 6.2 Q2 — the diff lead: literal pool vs node registration

### 6.2.1 The region `0x4020F0F8..0x4020F238` is a literal pool

| Test | Result |
|---|---|
| raw 4-byte word equal to `0x4020F100` anywhere in the slice | **0** |
| `ADR` (`add/sub rX,pc,#imm`) targeting `[0x4020F0F8,0x4020F238)` | **0** |
| `LDR`-literal sites (inside `FUN_4020E240`) whose pool address is in the region | **104** |
| the specific word `0x4020F168` | loaded by `ldr r2,[pc,#0x990]` @`0x4020E7D0` |
| previous function's end | `pop {r4-r8,sb,sl,fp,pc}` @`0x4020F0F4`; next function starts `0x4020F23C` |

So the diff report's "4-word-strided table of code pointers" is not a table: it is the
**literal pool of `FUN_4020E240`**, consumed slot by slot. This is the same pattern as
T-370 §3.1 (`0x404E40A8` was `FUN_404E3C80`'s literal pool, not a table). **DETECTED
(region contents) / CONFIRMED (mechanism).**

### 6.2.2 The registration is a node constructor's stores into fixed BSS

`FUN_4020E240` loads `r4 = 0x412C314C` (pool `0x4020F0FC`; a BSS UI object) and builds a
**view node** at `0x412C3708` (`r4+0x5BC`):

| Field | Address | Value | Source |
|---|---|---|---|
| node ID `+0` | `0x412C3708` (`r4+0x5BC`) | `0x200E` | `movw r3,#0x200e` @`0x4020E798` |
| `+4` | `0x412C370C` | 3 | `0x4020E7A0` |
| `+8` | `0x412C3710` | `psViewEffect->[+9]` | `0x4020E7AC-…` |
| `+0x14` | `0x412C371C` | `0x412C3158` (object+0xC) | `0x4020E7F0` |
| `+0x18` | `0x412C3720` | `0x412C3708` (self) | `0x4020E7EC` |
| `+0x1C` | `0x412C3724` | **`0x402121E4`** | `0x4020E7CC` |
| **`+0x20`** | **`0x412C3728`** | **`0x4022AAFC` (FilmFilterSubLcdDrawer)** | **`str r2,[r4,#0x5DC]` @`0x4020E7D8`** |
| `+0x24` | `0x412C372C` | **`0x4021C8F0`** (`ViewMenuHandlerIQFilmSimulationFilter`) | `0x4020E7E4` |

`FUN_40211F40` (`[0x40211F40,0x4021214C)`) builds a second node at `0x412C3D8C`
(`r4+0xC40`, ID `0x20AA`), with `[node+0x1C] = 0x40211EC0`, **`[node+0x20] = 0x40208CB0`**
(`str r3,[r4,#0xC60]` @`0x40211FAC`, loaded from pool `0x40212160` @`0x40211FA4`), and
`[node+0x24] = 0x4021A654`; a second element block follows at `object+0xC8C..` with a
`0x20AB` ID at `+0xC98` (its own fields were not mapped here).
`FUN_4021218C` (`EnterViewMenuFilmSimuFilter`) calls the view pusher `FUN_40451438`
(`0x402121BC`), which writes `*0x413B5B94` (`str r0,[r3,#8]` with `r3 = 0x413B5B8C`
@`0x40451440`) — i.e. the film-menu node is pushed as the current view.

**This is the `[node+0x20]` registration the hunt predicted, in concrete form:** a
constructor writes a static code pointer into a fixed BSS node's `+0x20`, the node is
pushed into `0x413B5B94` on menu entry, and `FUN_404E3BAC` dispatches `[node+0x20]` with
`blx`. It is *not* runtime-computed; it is a constructor + BSS store. The node-layout
mapping (`+0x5BC` = node+0, `+0x5DC` = node+0x20) is **PROVISIONAL**; the store addresses
and values are **CONFIRMED**. Only two film-drawer addresses are installed as data words
anywhere in the image — `0x4022AAFC` @`0x4020F168` and `0x40208CB0` @`0x40212160` — so
this census is complete for the drawer set.

### 6.2.3 The drawer chain and its value source

`FUN_40208CB0` (`ViewMenuFilmSimuFilterDrawer`) reads `[[0x413B5B94]+0x28]` and calls `FUN_4022AAFC`
(`0x40208D20`); `FUN_4022AAFC` sets OSD layer `0x14` (`0x4022AB14` → `0x401FF9D4`) and
calls `FUN_4022A5A4` (`0x4022AB30`). `FUN_4022A5A4` reads `psViewEffect` (`0x40D65418`,
`0x4022A5A8`) and branches on `[+9]` (`nMenuFilmFilter`):

| `[+9]` | Field read | Mapping | Tail call |
|---|---|---|---|
| 0 | `[+6]` `nFilmSimulationSelect` | jump table `0x4022A5EC` (0..9); index 0 → `r1=0`; 1..7 → `r1=1..7`; 8 → nested `[+3]` switch; 9 → `r1=0xC` | `b 0x402294D4` (FSIM) @`0x4022A634` |
| 1 | `[+7]` `nXFilterSelect` | `0x10..0x23` → `0x4022A7E8` jump table (18 entries) | `b 0x402298E0` (FT1) @`0x4022A9EC` |
| other | — | — | `b 0x4022A338` @`0x4022AAC8` |

So the chain reaches the **same FSIM icon drawer** as the L2 arm (§2) for
`nFilmSimulationSelect` 0..9, and index 0 draws `PRO.PNG` (Provia). **The value source is
the live configuration (`psViewEffect`), not the photo's PB info** (`*(0x40E0F51C)+0x5E`);
it does **not** run `FUN_40561F64`, does **not** use a local buffer, and has **no
`[+0x1A0] == 0x29` gate**. The L2 mechanism and this chain can both produce Provia, for
different reasons: a failed/unset photo-derived conversion (A) vs a live config of 0 (B/C).

### 6.2.4 `FUN_402297E0` and the diff's "no indexed caller"

With the fixed index, `FUN_402297E0` (`ViewMenuOsdSubFilmMenuDraw2`) has **one indexed
direct caller, `FUN_402111C0`** (`View_PreviewInfoFilmSimulationFilter2`,
`0x40445250 → 0x402111C0`), and `FUN_402111C0` is called by `FUN_40445250`
(`DrawPreviewInfoSimple`, `0x403FFD54`). The diff report's "no indexed direct caller" was
true for the old index only (another D1-class gap). The function itself is an **OSD menu
icon draw** on layer `0x14` (`0x401FA4E8`/`0x401FA5F4`, `0x41317ADC`), using no
FSIM/FT1 resource; it is not the film-sim icon draw.

## 6.3 Q3 — the complete candidate set for the lever-review sub-LCD draw

Every held-byte path that can put a film-sim/filter icon on the sub-LCD, with what is
proven, whether it can show Provia, where a fix would sit, and whether that site meets the
owner's standing requirements (**executes only on the review path; never at boot or in the
update menu**).

| # | Path (call site) | Value source | Can show Provia? | Grade | Fix site | Owner requirement |
|---|---|---|---|---|---|---|
| **A** | **L2 arm direct** `BL 0x405621D4` @`0x4041CD7C` (local 0x1AC-byte context) | photo PB info `*(0x40E0F51C)+0x5E` via `FUN_40561F64`; gate `[buf+0x1A0]==0x29` **fails** (buffer 0) | **YES, unconditionally** (index 0 → PRO) | **CONFIRMED bytes**; lever identity **UNKNOWN** | the arm's context at `0x4041CD7C`: set `[sp+0x2EC]=0x29` or pass a real PB context | **boot: PASS** (message-triggered arm; no boot caller of the dispatcher was found). **update: no link found (PROVISIONAL — the APP update-menu path was not traced). review-only: UNKNOWN** (depends on L2=review) |
| **B** | **IQ film-simulation filter node** `[0x412C3728] = 0x4022AAFC`, installed by `FUN_4020E240` @`0x4020E7D8`; dispatch `[0x413B5B94]→[+0x20]` | live `psViewEffect[+9]/[+6]` | **YES if live config = 0** (index 0 → PRO) | installation **CONFIRMED**; review reachability **UNKNOWN** | the node's `+0x20` or `FUN_4022A5A4`'s field read | boot/update: **no boot/update entry found** (entered by the IQ menu handler `0x4021C8F0`); review-only: **FAIL** — a shared menu node; a fix here affects the IQ film menu |
| **C** | **Film-sim menu node** `[0x412C3D8C+0x20] = 0x40208CB0`, installed by `FUN_40211F40` @`0x40211FAC`; pushed by `EnterViewMenuFilmSimuFilter` @`0x402121BC` | live `psViewEffect` via `0x4022AAFC→0x4022A5A4` | **YES if live config = 0** | installation + push **CONFIRMED**; review reachability **UNKNOWN** | node `+0x20` (0x40208CB0) or the selector | boot/update: **no boot/update entry found** (entered by `EnterViewMenuFilmSimuFilter`); review-only: **FAIL** — the ViewMenu film-sim menu |
| **D** | **FilmCamModeDrawer** `FUN_404B25B0` → `FUN_4022A5A4` (callers `0x404B2A04…`) | live `psViewEffect` | **YES if live config = 0** | call **CONFIRMED** (index + T-343); review reachability **UNKNOWN** | `FUN_4022A5A4` or the FilmCamMode call | boot/update: no boot entry found; review-only: **FAIL** — FilmCamMode screen |
| **E** | **Normal playback** `PB_DrawFilmSimuFilter` callers `FUN_4046017C` (`PbMenuRatingOsdPhotoInfoDisp`), `FUN_40562460` (`PB_UpdatePhotoInfoDisp`) | real PB info; converter defaults to 0 if `[+6] != 0x8000` or `[+0x5E]` unmatched | **YES if the photo field is 0/unmatched** | callers **CONFIRMED**; not review | inside those functions | review-only: **FAIL** (playback/menu) |
| **F** | **BT pairing menu** fixed callbacks `0x404E05DC`/`0x404E014C` → `0x402294D4` index 0 | constant 0 | **YES (fixed PRO)** | **CONFIRMED** (T-370 §2.3) | n/a | review-only: **FAIL** (BT menu only) |
| **G** | **`dosd` debug sink** `0x4043B580` (`ViewOsdSubDrawFilmSimulatio`) | constant `r1=9` | no (index 9) | call **CONFIRMED**, debug-only (T-343/T-356b) | n/a | review-only: **FAIL** (debug command) |
| **H** | **OSD sub-film-menu icon** `FUN_402297E0` (`ViewMenuOsdSubFilmMenuDraw2`) | OSD rect/icon object `0x41317ADC`, layer 0x14 | not the FSIM icon (OSD draw) | **CONFIRMED bytes**; role PROVISIONAL | n/a | review-only: **FAIL** (menu OSD) |

**Reading of the set.** The only candidate with a *review-style* draw proven in the held
bytes is **A** — the L2 arm's direct `PB_DrawFilmSimuFilter`, where the photo-derived
conversion is skipped because the local context lacks the `0x29` sentinel. The
menu/FilmCamMode candidates **B–D** use the same icon family but read the **live config**;
they would show Provia only if the live config is 0 (the owner's T-344 discriminator:
set a non-Provia current sim; if the review follows it, the path is live-config; if it
still shows Provia, it is A-like). **E–H** are Provia-capable or adjacent but are not
review paths. No held-byte path names the lever review's own node; the registration
mechanism is now CONFIRMED for the film-menu nodes, but the review node's identity is not.

**Fix-site implication.** A fix on any of B–D is **not review-only**: those sites are
shared menu/FilmCamMode draws and fail the owner's standing requirement unless gated on
the review node/mode (whose identity is the open question). A fix on A is naturally scoped
to the L2 message path (not boot, not the updater), and is review-only **iff** L2 is the
review's message. That is why the L2-vs-SNAP2 lever identity is the decisive unknown.

## 6.4 Follow-up self-check and handoff

1. **Bytes/operands/ranges.** All cited words are re-read by
   `tests/t376-followup_candidates.py` (`0xE59F2990`, `0xE58425DC`, `0xE5843C60`,
   `0xE59F31B4`, `0xE5D34009`, `0xE5D32006`, `0xE3520009`, `0x979FF102`, `0xE3A01000`,
   `0xEAFFFBA6`, `0xE5D33007`, `0xEAFFFBBB`, `0xEAFFFE1A`), and the branch targets are
   recomputed. Ranges are `[start,end)`; `FUN_4020E240`'s pool is outside its body
   (`[0x4020E274,0x4020F0F8)` vs pool `0x4020F0F8..`), which is why the literal-pool
   reading is testable.
2. **Branch/CFG.** Q1 uses every direct branch (B/BL/BLX/Bcond) to exact entries, depth 8;
   the five callbacks' roots are explicit. Q2's chain is straight-line with branch-target
   checks at `0x4022AB30`, `0x4022A634`, `0x4022A9EC`, `0x4022AAC8`.
3. **Value/length flow.** The selector's fields are `psViewEffect` offsets `+6/+7/+9`
   (byte loads); the photo path's source remains `*(0x40E0F51C)+0x5E`. The node stores are
   4-byte fixed-address writes; the node-to-slot push is `FUN_40451438`'s `str r0,[r3,#8]`
   with `r3 = 0x413B5B8C`.
4. **Alternative interpretation.** (i) the `+0x5BC` ID is not node+0 (then the `+0x20`
   mapping is PROVISIONAL, but the store addresses/values are confirmed); (ii) the
   film-menu node is not the lever review's node (stated as UNKNOWN); (iii) a fix on the
   live-config selector could be gated by the caller (not designed here).
5. **Label fit.** CONFIRMED for re-read bytes/edges/installations; PROVISIONAL for the
   node-layout mapping and the OSD role; UNKNOWN for the lever identity and every
   review-reachability link.

**Grades proposed:** C376-9 (SNAP2/view-callback closures reach none of the film draws at
depth 8, direct edges) **CONFIRMED-scoped**; C376-10 (`0x4020F0F8..` is FUN_4020E240's
literal pool, not a table) **CONFIRMED**; C376-11 (the `[node+0x20]` installations of
`0x4022AAFC` and `0x40208CB0` at `0x412C3728`/`0x412C3D8C+0x20`, by `0x4020E7D8` /
`0x40211FAC`) **CONFIRMED**; C376-12 (the chain reads live `psViewEffect` and reaches the
FSIM/FT1/third drawers; no `FUN_40561F64`/`+0x1A0` gate) **CONFIRMED**; C376-13
(`FUN_402297E0`'s one indexed caller) **CONFIRMED**; C376-14 (the complete candidate set,
§6.3) **PROVISIONAL** as a set (each row's bytes are graded in the table).

**Single best remaining unknown:** **which UI message the physical film lever produces**
(`MSG_KEY_L2` vs `MSG_KEY_SNAP2`). It decides whether candidate A (the L2 arm's direct,
photo-derived draw) is the review's draw; every other candidate is a shared menu/FilmCamMode
path that fails the "review-only" fix requirement. The free manual discriminator (T-344
§6(ii)) resolves the *value-source* half (live config vs photo); the message identity needs
the Silego source→key map or one owner-gated key/mode observation.

*End of the follow-up. Offline, read-only; the lead owns canonical grades and Linear.*
