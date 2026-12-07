# T-344 — the last static pass on the lever-review FSIM draw site: boundary reached

**Task:** XHF-577 (`T-344`, the final static pass). **Date:** 2026-12-06.
**Owner:** disassembly-analyst. **Mode:** static, offline, read-only. **No patch, no
payload, no live work.** This task carries a **hard stop condition**, which is met.

**Inputs (hash-verified by `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Index | `research/tooling/firmware-2.00-app-index.json` (direct `BL`/`BLX(imm)` only) |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL** |
| Tools | capstone 5.0.7 (repo venv), `xhalf.py`, `locate.py`; T-340's `t340_dis.py` |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t344_scan.py --check`
(0 failures, prints all three answers).

---

## 1. Verdict

**BOUNDARY REACHED.** All three bounded questions return **negative** over the scanned
classes:

| Q | Verdict | One-line |
|---|---|---|
| **Q1** the draw-callback table `0x404E40A8` | **NEGATIVE** | 27 static code-pointer entries in the image; **no held reference** to its base or any element (raw word, literal pool, MOVW/MOVT, ADR); no dispatcher or writer exists in the held bytes. |
| **Q2** the `SnapOneHold_Create` descriptor | **NEGATIVE** | `SnapOneHold_Create` (`0x404A04F8`) contains **no stored code pointer** (no literal-pool code load, no MOVW/MOVT code pointer, no ADR-to-code + store). |
| **Q3** review-reachable layer-`0x14` ∩ FSIM | **NEGATIVE** | 383 review-reachable functions (2 levels), 348 layer-`0x14` callers, and **A ∩ FSIM = EMPTY** (narrow and broad FSIM vocabularies); the review-reachable layer-`0x14` set is the FilmCamMode **FILMMODE icon family**, not FSIM. |

The lever-review FSIM draw is a **runtime-registered** draw not reachable from the held
bytes by direct edges, literal/ADR references, register-chained base references, or
stored-pointer enumeration. The static investigation closes here.

---

## 2. Q1 — the table at `0x404E40A8` (negative)

`0x404E40A8` is a contiguous array of **27 static code pointers** (0x404E40A8..0x404E4114,
`0x6C` bytes) in the image's initialised data. Entries include `0x404E40B8 = FUN_404E05DC`
(the FSIM-preview caller found in T-343). The base is **not referenced by any held word**:

| Scan class | Result |
|---|---|
| raw 4-byte word == table base (`0x404E40A8`) | **NONE** |
| raw 4-byte word == any element, outside the table's own slots | **NONE** |
| LDR-literal pool word == base | **NONE** |
| MOVW/MOVT immediate pair == base | **NONE** |
| PC-relative ADR into `[base, base+0x6C)` | **NONE** |

So there is **no held dispatcher** (no code indexes the table by a static base) and **no
held writer** (no code stores into its slots). The table is consumed through a runtime
mechanism — a menu/view descriptor pointer loaded from a global, or a registered callback
— that is not statically initialised in the token stream.

**Dispatcher callers (≤2 levels):** not applicable — no dispatcher exists to follow.

---

## 3. Q2 — `SnapOneHold_Create` stored code pointers (negative)

`SnapOneHold_Create` (`0x404A04F8`..`0x404A08B8`) was scanned for every way a code VA can
enter a register and be stored:

| Class | Result |
|---|---|
| literal-pool `ldr rX,[pc,#imm]` whose pool word is in `[0x40000000,0x40E38400)` | **NONE** |
| MOVW/MOVT pair forming a code VA | **NONE** |
| PC-relative ADR to a code VA | **NONE** |
| `str/strh/strb` of any such register | **NONE** |

It creates/fills an object and calls helpers, but it stores **no function pointer**. T-342's
1-hop call scan already found no FSIM drawer; this closes the stored-pointer half. Any
callbacks on the created view are registered by a *callee* or through a runtime table, not
by `SnapOneHold_Create` itself.

---

## 4. Q3 — review-reachable layer-`0x14` ∩ FSIM (negative)

**Sets computed** (edges from the index's direct `BL`/`BLX(imm)` edges; 2 levels):

- **A (review-reachable):** callees of the `MSG_KEY_SNAP2` arm
  (`0x40420380..0x40420520`), `SnapOneHold_Create` and callees, and the four FilmCamMode
  queue consumers `FUN_404B1538`/`FUN_404B3B60`/`FUN_404B7A5C`/`FUN_404BB734` and callees,
  closed to 2 levels → **383 functions**.
- **Layer-`0x14` callers:** `BL`/`BLX(imm)` sites to `FUN_401FF9D4` whose preceding window
  sets `r0 = 0x14` → **348 functions**.
- **FSIM vocabulary:** callers of `FUN_402294D4` (`0x402294D4`) and
  `ViewOsdSubDrawFilmSimulatio` (`0x4043B580`), plus literal-reference sites of the FSIM
  table `0x40B957C0` and the `A:\RO_RES\PNG\FIC\FSIM\*` strings → **6 functions**
  (`0x402294D4`, `0x402D75B0`, `0x4043B580`, `0x404E05DC`, `0x405621D4`, `0x4066C888`).
  Broadened to `PATORONE_FSIM`/`PLAY_FSIM`/`ICO_SHEET_` → 6 functions
  (`0x402294D4`, `0x402CF61C`, `0x402D75B0`, `0x404B876C`, `0x40508FB0`, `0x4066C888`).

**Intersections:**

| Set | Result |
|---|---|
| A ∩ layer-`0x14` | `0x40232030`, `0x4042D784`, `0x404336D0`, `0x40433E98`, `0x40433EE4`, `0x404341C4`, `0x4043BA24`, `0x4044ADB0` |
| **A ∩ FSIM (narrow)** | **EMPTY** |
| **A ∩ layer-`0x14` ∩ FSIM (narrow)** | **EMPTY** |
| **A ∩ FSIM (broad)** | **EMPTY** |

The 8 review-reachable layer-`0x14` functions are all **FilmCamMode main-screen** icon
draws: `ViewOsdMainDrawFilmCameraModeMain` (`0x404341C4`), `…CaptureNum` (`0x404336D0`),
the FILMMODE flash/charge/F icons (`0x40433E98`, `0x40433EE4`), the alt main draw
(`0x4043BA24`), `ViewOsdMainDrawIcon2in1Mode` (`0x4042D784`), `View_Tup_Config`
(`0x40232030`), and `ViewClearMainOSD` (`0x4044ADB0`). None calls the FSIM preview, the
FSIM sub-draw, the FSIM table, or the PATORONE/PLAY film-sim drawers.

**Side observation.** The PATORONE film-sim drawer `GetFilmImgRes` (`0x404323A4`) is called
from `ViewOsdMainDrawFilmCameraModeStart` (`0x404329B4`), `FUN_40433810`, and
`ViewOsdMainDrawFilmCameraModeExit` (`0x40433A50`) — the FilmCamMode Start/Exit screens,
not the main/review screen. It reads `psViewEffect->nXFilterSelect`, i.e. the live config,
not the photo's `+0x5E`. That is a plausible *adjacent* mechanism, but it is not the
lever-review sub-LCD draw and is not in the 2-level review-reachable set.

---

## 5. Scanned classes and blind spots

**Classes scanned:** direct `BL`/`BLX(imm)` edges (index, 2-level closure); literal-pool
words; MOVW/MOVT immediate pairs; PC-relative `add/sub pc,#imm` (ADR); register-chained
base references (`add rX, rY, #imm` near load sites); stored-pointer enumeration in the
descriptor; raw 4-byte word occurrences of the table base and elements.

**Blind spots:** `BX`/`BLX Rn` (computed targets); table dispatch by a runtime-computed
base (a pointer loaded from a global that is itself filled at boot or from a resource);
`MOVW`+`register` combinations not forming a static pair; functions whose index boundary
is missing (the multi-range `GetFilmImgRes` region is a known example) — so A is a **lower
bound**; and any draw registration that happens through a mailbox/queue or a pre-main
stage outside the APP slice. The layer-`0x14` premise itself is PROVISIONAL: `FUN_401FF9D4`
selects a generic OSD layer, and the held FilmCamMode main draws also use `0x14`, so
`0x14` is not proven to be the physical sub-LCD.

---

## 6. Recommendation (the resolver is now an owner decision)

The evidence best supports **(i)** as the direct resolver, with **(ii)** as a free
pre-check and **(iii)** as the build path:

- **(i) Owner-gated live read-only H12 round** dumping the mode/draw registration at the
  lever-review moment (the active OSD layer at `[0x40D7BCE0+0x14]`, the current view
  descriptor, and the draw callback). H12 is proven and read-only; this is the only route
  that yields the missing call-site directly. It carries the standing safety rules (owner
  go, card-state attestation, fail-closed driver).
- **(ii) Zero-tooling manual observation** (set a non-Provia sim as the *current* config,
  shoot, press the lever) — a free discriminator between "reads the live config" and
  "reset/defaults to 0". It does not give the call-site, but it narrows the patch
  semantics.
- **(iii) Design the patch against the known-correct reader path** (`FUN_40561F64` /
  `*(0x40E0F51C)+0x5E`, with the existing bitfield→index mapping and a natural stock
  fallback) and resolve the exact call-site empirically at the mandatory RAM-test stage.

**Which does the evidence best support?** **(i).** The static sources are exhausted and the
draw is runtime-registered; the H12 read-only round is the direct, low-risk way to obtain
the one missing fact. **(ii)** is worth doing first because it is free and discriminates
the patch semantics; **(iii)** is the eventual build/test path once the call-site is known
(the RAM test is mandatory for any patch regardless).

---

## 7. Self-check

1. **Bytes/operands/ranges** — the table is 27 words at `[0x404E40A8,0x404E4114)`; all
   scans are end-exclusive; `t344_scan.py --check` reports 0 failures.
2. **Branch/edges** — the reachability uses the index's direct edges; the layer-`0x14`
   call-site scan is word-level and data-safe; capstone register ids are converted to ARM
   register numbers (a bug caught and fixed during this pass).
3. **Negatives are scoped** — each class and blind spot is stated in §5; "no reference"
   means over the enumerated classes, not a universal negative.
4. **Label fit** — BOUNDARY-REACHED is correct: three bounded negatives with the classes
   and blind spots stated, plus the owner-route recommendation.

---

## 8. Handoff

**Claims:** C344-1 (table static, 27 entries, no held base/element reference → no
dispatcher/writer) **CONFIRMED**; C344-2 (`SnapOneHold_Create` stores no code pointer)
**CONFIRMED**; C344-3 (A∩FSIM = EMPTY, narrow and broad; the 8 layer-`0x14` review-reachable
functions are FILMMODE icons) **CONFIRMED**; C344-4 (PATORONE `GetFilmImgRes` is on the
FilmCamMode Start/Exit screens, reads `nXFilterSelect`) **PROVISIONAL**; C344-5 (the
lever-review FSIM draw is runtime-registered) **CONFIRMED-scoped**.

**Report:** `research/disassembly/T-344-draw-site-final-pass.md`.
**Script:** `scripts/disassembly/t344_scan.py` (`--check`).

**Remaining uncertainty:** the runtime draw registration (the one missing fact); the
physical meaning of OSD layer `0x14`.

**Recommendation:** owner route **(i)** — a read-only H12 round at the lever-review moment;
route **(ii)** as a free pre-check; route **(iii)** as the build/test path.
