# T-379 — DESIGN ONLY: the conditional film-lever fix (XHF-615)

> **Edit pass 2026-12-11** per the plan-critic's review `research/critiques/2026-12-11-t379-fix-design-critique.md` @ `2a819ef` (PROCEED WITH CHANGES) and T-381's validation: statement corrections only (advanced-combo scope, recovery conditioning, stage gate, verification requirements, writer domain, count hygiene). **No semantic changes to the validated patch design; no re-validation required.** The validated bytes (one-word trampoline, 28-word patch body, cave) are unchanged.

**Status: DESIGN ONLY — NO BUILD. Nothing has been created under `build/`, no
APP byte has been changed, no payload exists from this task, no camera/USB/live
work, no Linear writes.** The owner's stop is explicit: the design exists, but
nothing builds until the lever-identity question (L2 vs SNAP2) closes. No flash is authorised until **both** the lever identity (OQ-2) and the update-menu trace (OQ-3, §4.3) close. The identity closes the build gate; the update trace closes the flash gate (owner requirement (i)). This
document is the design the lead asked for under that condition; it is **not**
presented as working. The patch it describes is a byte-level proposal whose
offline emulation is green (`tests/t379-lever-fix-design.py`, 109 checks) and
whose on-camera behaviour is **UNKNOWN** until built, independently validated,
and run under an owner go.

**Task:** T-379 (Linear XHF-615, team XHF), patch-engineer, 2026-12-11.
**Conditional basis:** Finding F120 (XHF-614) — the L2 arm's direct draw is
CONFIRMED as bytes; whether the physical film lever produces `MSG_KEY_L2` is
UNKNOWN (device property). The record is not symmetric: T-342 §2.3 textually
leans SNAP2/ViewSnapOneHold (the only textual lever-review match), while
T-376/T-378 find a direct film-sim draw only on the L2 arm. If the lever
produces SNAP2, this design's site is wrong and the fix must be re-sited.
**Inputs (hash-verified in-script via `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL** (inherited) |
| Index | `research/tooling/firmware-2.00-app-index.json` (rebuilt, T-376) |
| L1 map | `research/captures/l1-map-complete.json` (section `0x413` → `0x41315406`) |
| Prior findings | F118 (XHF-579, incl. P7 patch conditions), F120 (XHF-614), T-376 §2/§6, T-378 §1 (147/147), T-340–T-344, T-342 §4 (see §1 — superseded in part) |

All ranges are `[start, end)`, end-exclusive. **Offline evidence:**
`tests/t379-lever-fix-design.py` — **109 PASS, 0 FAIL** (exit 0). Reproduce:
`.venv/bin/python3 tests/t379-lever-fix-design.py`.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| **Slot reconciliation (critic F6)** | The converter and the still parser read/write the **same** struct, `*(0x40E0F51C)`. T-342 §4's three-slot split is **refuted by its own cited addresses** (the dump reloads `r4=0x40E0F51C` before its `+0x5C/+0x5E` reads). The fix reads `pb = *(0x40E0F51C)` — the converter's slot. §1. | **CONFIRMED (bytes)**; T-342 §4 split **REFUTED** |
| **Patch semantics** | One marker store `[buf+0x1A0]=0x29`, gated on `pb!=0`, L1-section, and `[pb+6]` family. **No copy of `+6/+0x5E` is needed** — the converter never reads them from the buffer; it reads `pb` directly. The brief's copy premise is corrected on the bytes (§2). | **CONFIRMED (bytes + emulation)** |
| **Code-space mechanics** | The window `[0x4041CD50,0x4041CD7C)` (11 words) has **no slack**. A **trampoline** at `0x4041CD50` to a cave at `0x40E38274` (396 B of trailing zero padding, outside every indexed range) holds the relocated word + 28-word patch + branch back (30 words total). §3. | **CONFIRMED (bytes)**; cave safety **CONFIRMED-scoped** (scanned classes) |
| **Path exclusivity** | Boot: **CONFIRMED-scoped** (boot chain never dispatches UI messages; no boot caller of the dispatcher). Update menu: **PROVISIONAL** (FPUPDATE functions do not call the dispatcher/PB_Draw in the indexed graph; the menu path itself was not fully traced — critic F3). §4. | boot CONFIRMED-scoped / update PROVISIONAL |
| **Verifier + delivery** | Backdoor additive sum + first-stage load sum must be recomputed by the image-builder over the built image; UPD and NAND header untouched; F117 byte-exact pipeline with stock round-trip proof first. §5. | standing rules (distilled) |
| **Failure modes** | Corrupted arm → camera still boots, reflash stock from menu; PB race → parse precedes draw in the arm's own sequence; wild pb → section gate refuses; verifier miscomputed → rejected at APP load, no APP init, recovery H13 (menu unreachable); cave risk → discipline stated. §6. | — |
| **Emulation** | Stock Provia reproduced; patched follows all 7 bitfield pairs + 5 early-arm values; fallbacks (pb=0, wrong family, wild, unmatched) leave stock; register write-set = `{r0,r1,r2,ip}`; 6 mutants bite. §7. | **109/109** |

**One sentence for the lead:** conditional on L2, the cheapest correct fix is a
single guarded marker store in a trampoline cave — because the converter
already reads the photo struct itself, the patch's only job is to *permit* it
to run, and every other behaviour (including the stock fallback) is the
firmware's own.

---

## 1. The slot reconciliation (critic finding F6 — premise fix)

The plan-critic's retrospective (`research/critiques/2026-12-11-f120-promotion-retrospective.md`,
F6) required this design to resolve, from the converter's own bytes, which
slot holds the still photo's parsed values. The derivation:

### 1.1 (a) The converter's deref chain

```
0x40561F70  E59F3250  ldr r3,[pc,#0x250]   ; pool 0x405621C8 = 0x40E0F514
0x40561F74  E5932008  ldr r2,[r3,#8]       ; r2 = word at 0x40E0F514+8 = *(0x40E0F51C)
0x40561F78  E5D23048  ldrb r3,[r2,#0x48]   ; pb+0x48 (advanced gate)
0x40561F8C  E1D230B6  ldrh r3,[r2,#6]      ; pb+6 (early arms / 0x8000 family)
0x40561FF0  E1D235BE  ldrh r3,[r2,#0x5E]   ; pb+0x5E (film-sim bitfield)
0x40562048  E592304C  ldr r3,[r2,#0x4C]    ; pb+0x4C (advanced code)
```
So the converter dereferences the pointer word at **`0x40E0F514+8`, i.e.
`0x40E0F51C`** — the same word the slot's own name denotes. Its initialised
value in the slice is `[0x40E0F51C] = 0x413DA2D4` (BSS struct), while
`[0x40E0F520] = 0x40E65F1C` (a different object). The converter's other reads
are from its **argument** `r0` (the draw context/buffer): `[r0+0x1A0]` (the
gate) and `[r0+0xC0]` (`0x40561F84`). It does **not** read `[r0+6]`,
`[r0+0x5E]`, `[r0+0x48]` or `[r0+0x4C]` — the test scans the whole converter
body and asserts the absence of each.

### 1.2 (b) The still parser's store base

`FUN_4055D75C` (the MakerNote reader behind `PB_DirectRead_Fuji_MakerNote`,
called on the still branch of the playback open orchestrator `FUN_404470BC`):

```
0x4055D89C  E59F6A48  ldr r6,[pc,#0xA48]   ; pool 0x4055E2EC = 0x40E0F51C
0x4055D8A4  E5963000  ldr r3,[r6]          ; r3 = *(0x40E0F51C) = pb
0x4055D8AC  E1E380B6  strh r8,[r3,#6]!     ; zero pb+6; dst = pb+6
0x4055D8B4  E3012401  movw r2,#0x1003      ; tag 0x1003 (2 bytes) -> pb+6
0x4055D8CC  E1E385BE  strh r8,[r3,#0x5E]!  ; zero pb+0x5E; dst = pb+0x5E
0x4055D8D4  E3012401  movw r2,#0x1401      ; tag 0x1401 (2 bytes) -> pb+0x5E
0x4055D8EC  E5C6805C  strb r8,[r6,#0x5C]   ; pb+0x5C = 0 (r8 = 0) — dead gate
```
The still parser writes the photo's family word (tag `0x1003`) and film-sim
bitfield (tag `0x1401`) into **`*(0x40E0F51C)`** — the identical slot word
the converter dereferences. The video parser converges on the same slot
(`PB_VideoParse` area: pools `0x40545C30 = 0x40E0F51C` at `0x405458C4`,
`0x40545930`, `0x4054595C`, `0x405459A0`, writing `+0x48/+6/+0x4C/+0x5E` by
the same tag numbers) — convergence, not a distinct "video slot".

### 1.3 Where T-342 §4 goes wrong

T-342 §4 claims the PB dump `FUN_4068302C` reads `+0x5C/+0x5E` from
`*(0x40E0F520)` (the "still-image slot"), citing `0x4068342C/0x4068343C`.
The bytes between the citation and the load:

```
0x4068303C  ldr r4,[pc,#0x848]  ; pool 0x4068388C = 0x40E0F520  (first half)
...                              ; first-half fields (+0x58,+0xD1,+0xDE,+0x96...)
0x406833E0  ldr r4,[pc,#0x580]  ; pool 0x40683968 = 0x40E0F51C  (RELOAD)
0x4068342C  ldrb r1,[r3,#0x5C]  ; r3 = *(0x40E0F51C) — after the reload
0x4068343C  ldrh r1,[r3,#0x5E]
```
The `+0x5C/+0x5E` reads are **after** the reload to `0x40E0F51C`. T-342 §4
attributes them to the first-half base. Its CONFIRMED three-slot split
(`0x51C` = video, `0x520` = still) is therefore **refuted by its own cited
addresses**; the `0x520` struct (initial `0x40E65F1C`) is the dump's
first-half/OSD context, whose fields the dump reads at other offsets.
**Grades:** converter reads `*(0x40E0F51C)` — CONFIRMED; still parser writes
`*(0x40E0F51C)` — CONFIRMED; (a) and (b) are the same struct — CONFIRMED;
T-342 §4 split — **REFUTED** (lead to record the correction; this design does
not edit T-342 or Linear).

### 1.4 Corrected premise for the fix

**The fix reads `pb = *(0x40E0F51C)`** — the converter's slot, at draw time.
Whatever the capture-time history, at the review moment the L2 arm has just
run `BL 0x404470BC` (the open/parse) before the draw (§6.2), so this slot
holds this photo's parsed values. The emulation asserts the reconciled slot:
a mutant reading `*(0x40E0F520)` (M2) fails the valid case because that
struct's `+6` is 0. No "video-editor value" can be supplied by this design,
because the converter itself would read the same wrong struct in normal
playback — and normal playback is correct (owner observation), which is
itself evidence the slot is the still photo's.

---

## 2. The patch's exact semantics

### 2.1 Where it sits

Between the stock `memcpy(sp+0x22A, *(0x40D65424)+0xCA, 0x1E)` (`BL`
@`0x4041CD4C`) and the draw `BL 0x405621D4` (@`0x4041CD7C`, `r0=1`,
`r1=sp+0x14C`), via the trampoline of §3. The stock buffer at that point is
`memset(sp+0x14C, 0, 0x1AC)` (`@0x4041CD34`) plus the 0x1E-byte copy landing
at `buf+0xDE..0xFC` — `[buf+0x1A0] = 0`, `[buf+0xC0] = 0`.

### 2.2 The copy set, derived from the converter's bytes (correcting the brief)

The converter's complete read set (T-379 test, whole-body scan):

| Read | Base | Offsets | Role |
|---|---|---|---|
| `0x40561F64` gate | `r0` (buffer) | `+0x1A0` | `cmp #0x29; bxne lr` — permit conversion |
| `0x40561F84` | `r0` (buffer) | `+0xC0` | zero-check skip (outcome-neutral, §2.4) |
| `0x40561F78` | `r2 = pb` | `+0x48` | advanced-path gate |
| `0x40561F8C` | `r2 = pb` | `+6` | early arms `0x310/0x500-0x503`, then `0x8000` family |
| `0x40561FF0` | `r2 = pb` | `+0x5E` | 7-pair bitfield → index |
| `0x40562048` | `r2 = pb` | `+0x4C` | advanced code → indices `0xD..0x28` |
| `PB_Draw 0x4056221C` | `r6` (buffer) | `+0x1A0` | index → table/drawer |

**The buffer is read at exactly two offsets: `+0x1A0` and `+0xC0`.**
Consequently:

- The **only required store** is `[buf+0x1A0] = 0x29` (the marker). It is
  also F118 P7(b)'s prescription (the field is not readable from known
  anchors — here it is a stack buffer, so the marker is *set*, not copied).
- Copying `[pb+6] → [buf+6]` and `[pb+0x5E] → [buf+0x5E]` (the brief's
  "at minimum") is **dead**: the converter never reads those buffer offsets;
  it reads `pb` directly through the global slot. The early arms work
  because the converter reads `[pb+6]`, not because the patch copies it.
  This design **does not** include those copies, and the validator should
  treat any future claim that they are required as refuted by the scan
  above. (Defensive copies would be harmless — the buffer is stack — but
  misleading; rejected with this reason.)
- Copying `[pb+0xC0] → [buf+0xC0]` is also unnecessary (§2.4).

### 2.3 The gate

The patch sets the marker **iff all of**:

1. `pb = *(0x40E0F514+8) != 0` — the exact deref the converter performs
   (`ldr r2,[r3,#8]` @`0x40561F74`), using the arm's live `r4 = 0x40E0F514`
   (`ldr r4,[pc]` @`0x4041CD04`, pool `0x4041DCA0`).
2. `pb`'s 1 MB L1 section is `0x413` — `(pb>>20) == 0x413`, checked
   **before** any `[pb+...]` deref (fault-bounding; the held L1 map gives
   section `0x413` → descriptor `0x41315406`, a mapped section; the stock
   converter itself derefs `pb` in normal playback, so the section is
   mapped in normal operation). A wild pointer outside the section is
   refused without a deref.
3. `[pb+6]` (tag `0x1003` content, read `ldrh`) is in
   `{0x8000, 0x310, 0x500, 0x501, 0x502, 0x503}` — the converter's own
   non-advanced family set (early arms @`0x40561F9C..0x40561FE0` plus the
   `cmp #0x8000` @`0x40561FE4`).

On any failure (pb null, wrong section, wrong family): **the buffer is left
exactly as stock** — no store occurs, the draw defaults to index 0 =
Provia, today's behaviour.

**Notes on the gate's shape (deviations from the brief, stated plainly):**

- The brief specified the family gate as `[pb+6] == 0x8000` alone, while
  also requiring the early-arm family to work in emulation and assigning
  the `+6` copy the purpose of enabling the early arms. Those cannot all
  hold: a strict `0x8000`-only gate excludes the early arms by construction.
  This design implements the brief's *intent* (P7(a): gate on tag content,
  never on `+0x5C`) as the converter's full non-advanced family set, with
  `0x8000` as the primary arm. The validator should attack this first (§8).
- The advanced path (`[pb+0x48] != 0`, `[pb+0x4C]` code → indices
  `0xD..0x28`) is not separately gated by this patch. A photo with
  `fam ∈ set ∧ [pb+0x48]≠0` passes the patch gate and the converter draws
  the advanced index (converter-faithful, e.g. `0x100000 → 0xD`); a photo
  with `fam ∉ set` keeps the stock Provia fallback regardless of
  `[pb+0x48]`. Whether advanced photos are in scope is OQ-5; the built
  gate's advanced behaviour is "decodes iff `fam ∈ set`". (Corrected
  2026-12-11 per T-381 §2 / critic P1-1: the previous text claimed all
  advanced photos keep stock, which is false for the intersecting set.)
- `+0x5C` is never read by the patch. The still parser always writes
  `+0x5C = 0` (`strb r8,[r6,#0x5C]` @`0x4055D8EC`, `r8=0`) — a `+0x5C`
  gate is dead for stills (mutant M1b).
- An unmatched bitfield (`[pb+0x5E]` outside the 7 pairs, family `0x8000`)
  sets the marker, the converter runs, and defaults to index 0 — identical
  to stock. This includes the `0x0000` ambiguity (writer-emitted for
  index 1, parser default when the tag is absent): both give Provia, as in
  normal playback today.


### 2.4 Why `[buf+0xC0]` needs no copy

The converter's `ldrb [r0,#0xC0]` (@`0x40561F84`) only selects whether the
`[pb+6]==0` check is skipped (`bne 0x40561F9C`). In every case the index
outcome is identical: if `[pb+6]==0`, both routes reach the early arms and
default to 0; if `[pb+6]!=0`, both fall/jump to the early arms. Emulation
proves neutrality for families `{0,0x310,0x8000,0x1234}` with `buf+0xC0`
∈ `{0,0xFF}`. The stock `0` is therefore preserved by doing nothing.

### 2.5 The patch body (cave, §3) and its cost

28 patch instructions (plus the relocated word and branch-back; 30 words,
120 B total). Worst-case (pass) path executes all 28; fallback paths exit
after 4–10. Straight-line loads/compares/stores only — **no `BL`**, so `lr`
is never written. Register write-set `{r0,r1,r2,ip}` (proven from the
assembled decode, §7); `r3` (the relocated load's destination, live for the
`strb` @`0x4041CD58`), `r4–r8`, `sp`, `lr` untouched. Cost: tens of cycles
(L1-hit loads), negligible against the surrounding `memset`/`memcpy`/three
OSD `BL`s and the draw. **No new failure mode on the stock path:** the
fallback path performs no store and returns to the stock stream at
`0x4041CD54` with the stock register state (modulo dead `r0–r2,ip`).

Failure-mode discipline (AGENTS.md): what the patch changes is one stack
byte (`[sp+0x2EC]`, inside the `0x2F8` frame) on the gated path only; what
it preserves is every live register, the draw-state byte sequence, the
verifier inputs (recomputed, §5), the first stage and the NAND header; if
the patch is wrong, §6 enumerates the consequences and recoveries. A mistake
in this patch **cannot stop the APP before USB/PTP comes up** — it executes
only inside a UI message arm long after boot (§4); H13 is not needed for
that class and is not claimed for it.

Disable-without-reflashing: **this patch cannot be disabled without
reflashing.** It is a flashed APP change, not a card-gated behaviour. The
mitigations are the gate (stock fallback), the boot/update separation (§4),
and reflashing stock from the update menu (§6.1). Stated plainly per the
method's preference rule.

### 2.6 Writer domain for the early families (P2-2 — bounded check, 2026-12-11)

The converter-faithful gate (§2.3) is only a verification plan once the
early families are turned into sims. The writer chain, from the bytes:

- **Tag `0x1003` writer `FUN_4053768C`:** `sub r2,r2,#1; cmp r2,#8;
  ldrls pc,[pc,r2,lsl#2]` @`0x40537690..0x4053769C` with its 9-entry jump
  table at `[0x405376A4,0x405376C8)`: inputs **1–7 → `mov r3,#0x8000`**
  (@`0x405376D0`, the film-sim family); input 8 → `0x405376E0` (sub-selector
  `r3`: `==2 → 0x501` @`0x40537700`, `==3 → 0x503` @`0x40537710`,
  `==1 → 0x502` via `0x40537708`, else `0x500` @`0x405376F4`); input 9 →
  `mov r3,#0x310` (@`0x405376D8`); then `strh` + tag write
  `movw r3,#0x1003` @`0x40537730`.
- **Tag `0x1401` writer `FUN_40537770`:** `cmp r2,#7; ldrls pc,...`
  @`0x40537778..0x4053777C`, table at `[0x40537784,0x405377A4)`:
  input 0 → `0`, 1 → `0x200`, 2 → `0x120`, 3 → `0x600`, 4 → `0xB00`,
  5 → `0x800`, 6 → `0xA00`, 7 → `0x700`; `movw r3,#0x1401` @`0x40537814`.
- **Icon naming (FSIM drawer `FUN_402294D4`):** index → PNG pool strings:
  0 `PRO`, 1 `VE`, 2 `AT`, 3 `CC`, 4 `RE`, 5 `CNEG`, 6 `NNEG`, 7 `ER`,
  8 `AR_S`, 9 `AR_Y`, 10 `AR_R`, 11 `AR_G`, 12 `SE`
  (pools `0x402296B0..0x402296DC`, e.g. index 12 → `SE.PNG` @`0x402295C0`).

Chained, the early families name the **art-filter / sepia** sims —
`0x310→SE`, `0x500→AR_S`, `0x501→AR_R`, `0x502→AR_Y`, `0x503→AR_G`
(note the `501/502` order swap: `0x501→10 (AR_R)`, `0x502→9 (AR_Y)` in
the converter) — while the main film sims (`AT/VE/CC/RE/CNEG/NNEG/ER`)
produce `0x8000` + a bitfield. **Grade: writer mapping + icon naming
CONFIRMED (bytes);** what UI mode the writer inputs 8/9 correspond to is
**PROVISIONAL** (inferred from the AR/SE names, not from a UI label).
Consequence: Tier-3 verification photos for the early arms must be shot
in the **art-filter / sepia** modes, not the film-sim modes (§9). If no
writer output in stills produces the early values, verification covers
the `0x8000` families primarily and the early arms remain
emulation-proven only — the Tier-3 proposal must state which.


---

## 3. The code-space mechanics

### 3.1 The window has no slack

`[0x4041CD50, 0x4041CD7C)` is **11 words** (0x2C bytes; the brief's "12
words / 0x30" is off by one — the draw `BL` at `0x4041CD7C` is end-exclusive):

```
0x4041CD50 E5943000  ldr r3,[r4]          ; draw-state struct
0x4041CD54 E3A02005  mov r2,#5
0x4041CD58 E5C32886  strb r2,[r3,#0x886]  ; draw-state := 5 (PB_Draw requires 5)
0x4041CD5C E5953000  ldr r3,[r5]
0x4041CD60 E593013C  ldr r0,[r3,#0x13C]
0x4041CD64 E5931140  ldr r1,[r3,#0x140]
0x4041CD68 EBxxxxxx  bl  0x402294C0
0x4041CD6C E3A00001  mov r0,#1
0x4041CD70 EBxxxxxx  bl  0x402294B0
0x4041CD74 E28D1F53  add r1,sp,#0x14C
0x4041CD78 E3A00001  mov r0,#1
; 0x4041CD7C EB051514  bl  0x405621D4     (outside the window)
```
Every word is live: the draw-state store is required by `PB_Draw`
(`cmp r3,#5` @`0x40562224`), the loads feed the OSD `BL`s, the `mov/add`
feed the draw `BL`. No dead word, no padding run, no skippable branch. A
code-scoped whole-slice branch scan finds **no branch into the window**
from anywhere (all arm-internal branches target other arm addresses; the
test asserts the empty set). Inline insertion is impossible; the patch
needs a trampoline (or a wholesale tail relocation, rejected below).

### 3.2 Chosen mechanics: one-word trampoline to a cave

- **Site:** replace the single word at `0x4041CD50` (`ldr r3,[r4]`,
  `0xE5943000`) with `B cave` (relative branch, in range: the cave is
  ~0xA10000 bytes away, well within A32 `B` ±32 MB).
- **Cave:** `[0x40E38274, 0x40E38400)`, 396 B — the trailing zero padding
  after the last indexed function `FUN_40E3824C`, which ends exactly at
  `0x40E38274`. Cave layout: the relocated `ldr r3,[r4]` (same word),
  the 28-word patch body (§2.5), then `B 0x4041CD54`. Total 120 B;
  276 B of zero padding remain after it.
- **Why this cave (discipline):** (i) outside every indexed range
  (start and end asserted); (ii) all-zero in stock (asserted, 396 B);
  (iii) no literal-pool reference to any cave address (asserted over the
  whole range); (iv) no code-scoped branch into it (asserted); (v) it
  begins exactly where the boot blob copy ends
  (`[0x40E37C00,0x40E38274)`, T-336 §3.4) — the loader's copy cannot
  overwrite it, and it is not part of that blob; (vi) using it does not
  change the image size, so no size-field/header change is needed. The
  builder must fail closed if the stock cave bytes are not all zero
  against the pinned slice hash. Blind spot (stated): data words that
  decode as branches outside indexed ranges were excluded from the branch
  scan; a runtime-computed jump into the padding cannot be excluded from
  the bytes — the same blind spot every cave choice carries.
- **Why not relocate the whole tail** (move all 11 window words to the
  cave and branch back after the draw)? It would need a larger cave, would
  duplicate the draw `BL`'s return handling, and would break any
  (currently none) branch into the middle of the tail. The one-word
  trampoline overwrites the least, keeps 10 of 11 stock words in place,
  and leaves the draw call itself untouched. **Minimal-risk choice.**

### 3.3 Register budget at `0x4041CD50`

Derived from the arm's flow (entry `0x4041C8CC` → site):

| Register | State at site | Patch treatment |
|---|---|---|
| `r4` | `0x40E0F514` (loaded @`0x4041CD04`; preserved across the `BL`s by AAPCS — the stock code reloads through it @`0x4041CD50` and restores through it @`0x4041CD88`) | **live — read only** (the `ldr r0,[r4,#8]` source) |
| `r5` | `*(0x40D65424)` (loaded @`0x4041C980`) | **live** (used @`0x4041CD5C`) — untouched |
| `r6` | `0` (proved by `subs r6,r0,#0; beq` @`0x4041CD14/18`) | **live** (used @`0x4041CD80`) — untouched |
| `r7` | saved draw-state byte (loaded @`0x4041CD0C`, restored @`0x4041CD8C`) | **live** — untouched |
| `r8` | no mention in the whole arm (`r8`/sb/sl/fp scan over `[0x4041C8CC,0x4041DC94)` empty) | dead here, but callee-saved — untouched regardless |
| `r0–r3` | memcpy return/args; every one is rewritten in the window before any read (`r2`@CD54, `r0/r1`@CD60/64, `r3`@CD50 itself) | **dead — scratch** |
| `ip` (`r12`) | caller-saved scratch; no live read across the site | **dead — scratch** |
| `sp` | frame base (`sub sp,#0x2F8` @`0x4041AB74`); buf at `sp+0x14C`, marker at `sp+0x2EC` (inside frame) | read only (`add r1,sp,#0x14C`) |
| `lr` | return to the dispatcher caller | **never written** (no `BL` in the patch) |
| APSR | stock window instructions are all unconditional; no stock reader of flags across the site | patch may clobber flags (its own `cmp`s set them) |

AAPCS: the patch is straight-line code inside a function that already
pushed `{r4–r8,lr}`; it writes only caller-saved registers and preserves
every callee-saved register, `sp` and `lr` — the same discipline the
payload rules demand, satisfied by construction and asserted from the
assembled decode (write-set `{r0,r1,r2,ip}`).

---

## 4. The path-exclusivity evidence (owner requirement (i))

The patch executes **only** when the `MSG_KEY_L2` arm runs. Three links:

1. **The arm is reached only via UI message dispatch.** `FUN_4041AB6C`
   (entry `0x4041AB6C`, `push {r4–r8,lr}; sub sp,#0x2F8`) dispatches on the
   message id in `r0`. The L2 arm is entered from `beq 0x4041C8CC`
   @`0x4041ABFC` after `ldr r3,[pc]` (pool `0x4041BB28 = 0xF000001B`);
   `sub r3,r3,#6; cmp r0,r3` — i.e. `r0 == 0xF0000015 = MSG_KEY_L2`
   (T-378 §1.1; re-derived in the test). The arm ends `b 0x4041F86C`
   @`0x4041D08C`. Indexed callers of the dispatcher are the UI/view
   functions `FUN_40421250` (DoSnapOneEvent context, BL sites
   `0x404213C0/0x404213E0`), `FUN_40422F28` (ViewCreate), `FUN_40425898`
   (LeaveUIViewGroup) plus the dispatcher itself — no boot/update caller.
   **Grade: CONFIRMED-scoped** (indexed callers; 49.65% of the slice is
   unindexed, so "no caller" means in the indexed graph — the D1 lesson).
2. **The boot path does not dispatch UI messages.** The boot chain is
   ROM → first stage (UPD) → APP `+0x200` trampoline → backdoor verifier
   `0x40000338` → reset → APP init (checkpoint 3 §3.2–3.3; T-336 §4.3
   three-way table). No step in that chain is a UI message dispatch, and
   the APP's `+0x200` path (`0x40000200 → b 0x40000338`) never calls
   `FUN_4041AB6C`. A corrupted arm therefore cannot affect boot (§6.1).
   **Grade: CONFIRMED-scoped** (boot-chain bytes; same index caveat).
3. **The firmware-update menu path does not involve `MSG_KEY_L2`.**
   Bounded work done for this design: the FPUPDATE-bearing functions
   (`FUN_402EC23C` "D:\FPUPDATE.DAT", `FUN_402ECB0C` "FPUPDATE Save",
   `FUN_405AE02C`, `FUN_4057EEA0` FW_UPDATE log) have indexed callees that
   include neither `FUN_4041AB6C` nor `PB_DrawFilmSimuFilter`; the sole
   literal reference to `0xF0000015` is in the AFLAMP/reflash dispatcher
   `FUN_405DB640`, which branches to its own AF-lamp arm, not to
   `FUN_4041AB6C`'s L2 arm. The update *menu/view* chain itself was not
   fully traced. **Grade: PROVISIONAL** (critic F3 — this design does not
   close requirement (i) for the update menu; the validator should treat
   "never on the update menu" as unproven until the menu path is traced).

Net: a bad patch can misbehave **only on a lever/key message in normal UI
operation** — it cannot prevent boot, and (provisionally) cannot affect
the update menu. That is exactly the owner's requirement (i) shape; its
update half remains open. No flash is authorised until **both** the lever identity (OQ-2) and the update-menu trace (OQ-3, §4.3) close. The identity closes the build gate; the update trace closes the flash gate (owner requirement (i)).

---

## 5. The verifier and the delivery requirements (owner requirement (ii))

- **APP backdoor verifier** (`0x40000338`, entered from the `+0x200`
  trampoline on every handoff; checkpoint 3 §3.5): an in-image additive
  byte sum (loop `ldrb ip,[r0,r3]; add r2,r2,ip` @`0x40000488..0x40000498`)
  over image blocks derived from the NAND header fields, compared against
  the stored sum (`cmp r7,r3` @`0x40000578`), with the `"ckum(%04x)"` /
  `"bk OK(%d)"` strings at `[0x40000984,0x40000A90)`. **Both patched
  ranges disturb it** (the site word in the arm, the cave words at the
  image tail): the image-builder must **recompute the stored sum over the
  built image** and the validator must **run the check over the built
  image** (not over the design). Exact block geometry is the
  image-builder's phase (F117 pipeline); this design's obligation is to
  name every byte range it changes: site `[0x4041CD50,0x4041CD54)` (1
  word) and cave `[0x40E38274,0x40E38274+120)` (30 words).
- **First stage's load sum** (`:DEF_FW2`-class arm, 16-bit sum over the
  loaded APP, checkpoint 3 §3.5) and the **container sum** (32-bit additive
  sum over the FPUPDATE container, checkpoint 3 §3.4): recomputed by the
  pipeline as for any APP change; the builder's stock round-trip proof
  (byte-exact reproduction of stock `FPUPDATE.DAT` from extracted parts)
  must be recorded **before** any modified image is emitted.
- **Never touched:** the first-stage (UPD) bytes and the NAND
  reserved-block header (standing rule, AGENTS.md §Modification artifacts).
  The cave choice (§3.2) needs no size change, so no header field is
  implicated by this design on the bytes.
- **Delivery:** the F117 byte-exact pipeline into `build/images/`
  (git-ignored), flash-readiness review by the independent validator on
  the exact built hash. **This design authorises none of that** — it is
  the handoff the lead/validator gate.

---

## 6. The failure modes, each with its recovery (owner requirement (iv))

| # | Failure | What happens | Recovery |
|---|---|---|---|
| (a) | **Corrupted arm** (bad trampoline, bad cave, wrong branch) | The L2 key misbehaves or the camera hangs **on the lever press**. The camera **still boots**: the arm is UI-message code reached only after dispatch (§4.2), and the boot chain (`+0x200 → 0x40000338 → reset`) never enters it. USB/PTP (booted long before any key dispatch) is unaffected. | **Reflash stock `FPUPDATE.DAT` from the update menu — conditional on §4.3 closing.** Until the update-menu trace closes, the recovery for a patch that misbehaves on that path is **H13** (first-stage load-failure class). A power cycle does **not** fix a flashed patch (it is persistent) — stated plainly. |
| (b1) | **PB race — parse failure** | Shown impossible *for the parse-vs-draw order* from the arm's own sequence: `BL 0x404470BC` (open/parse, @`0x4041C984`) precedes `memset/memcpy` and the draw `BL` (@`0x4041CD7C`); the parse populates `pb` before the patch reads it. If a review of some photo somehow failed to parse (tag absent → `+6/+0x5E` zeroed by the parser's `strh r8,[r3,#6]!`/`#0x5E]!`), the family gate fails → **stock Provia**, never a wrong icon. | None needed — stock fallback by construction. |
| (b2) | **PB race — stale-passing** (split out 2026-12-11, P2-1) | The single global `pb` slot holds a **previous** photo's values that still pass the family gate. The patch then draws the **previous photo's sim — the WRONG sim, not stock Provia**. Trigger: the arm's parse did not refresh the slot for *this* photo (or refreshed a different open) while the stale family still passes. The bytes cannot exclude this (OQ-4). | **Reflash stock** (the fallback cannot detect it). Detection: the two-photo sequence in §9 (different sims back-to-back) — a single-photo own-sim observation cannot separate (b2) from SUCCESS. Pre-declared reading: wrong sim shown → (b2), report (§9 reading (iv)). |
| (c) | **Wild pb** | pb null → gate refuses before any deref. pb outside L1 section `0x413` → section check refuses before any `[pb+...]` deref. pb inside the section but garbage → family check fails → stock. No patch path dereferences an unvalidated pointer; the converter's own derefs are reached only after the gate passes. | Stock fallback; no recovery action needed. |
| (d) | **Verifier miscomputed** (builder error) | The update is **rejected at APP load**: the backdoor verifier's failure arms print "reboot" → `[0x1000003C]=1` reset request (`0x400005B8`), or "can't recovery" → assert (`0x400005D4`); **no APP init this boot** (T-336 §5). The camera does not run the broken APP. | Rebuild with the recomputed sum (builder). **If a bad image were ever flashed, the update menu is unreachable (no APP init) — recovery is H13, not menu reflash.** H13 covers this load-failure case. |
| (e) | **Trampoline/cave risk** | A badly placed cave could corrupt other code/data. Discipline: cave selection per §3.2 (zero-filled, unreferenced in the scanned classes, outside every indexed range, after the boot blob, size unchanged); builder fail-closed on stock cave bytes; validator re-runs the §3.2 scans over the *built* image and diffs **every** changed byte against the declared ranges (site 1 word + cave 30 words — any other diff is a build defect). | Rebuild; reflash stock if flashed. |
| (f) | **Wrong-site risk (L2 ≠ lever)** | If the physical lever produces SNAP2, this patch changes a draw the lever never triggers — the bug remains, and the patch is inert-but-flashed. | The stage gate (§4): nothing builds until identity closes; no flash until identity **and** the update-menu trace close. If identity closes against L2, the design is dead and must be re-sited, not patched over. |

---

## 7. The emulation proof (offline, no build)

`tests/t379-lever-fix-design.py` — **109 PASS, 0 FAIL** (total from the
test's own PASS counter; per-group counts corrected 2026-12-11, P3-1 — the
previous grouping summed to 97). What it proves, in groups:

- **Provenance & slot reconciliation:** slice SHA/size pins;
  converter pool/slot chain (`0x40E0F514+8 = 0x40E0F51C`), all six
  converter read offsets, the *absence* of buffer reads at `+6/+0x5E/+0x48/
  +0x4C`, PB_Draw's single buffer read (`+0x1A0`); still-parser pool and
  tag writes (`0x1003→+6`, `0x1401→+0x5E`, `+0x5C=0`); video-parser same
  slot; dump reload refuting T-342 §4; initial slot values.
- **Site & cave:** all 11 window words (10 checked by value,
  2 `BL`s by target), parse/memcpy/draw `BL` targets, dispatcher
  `pool−6 = MSG_KEY_L2`; cave outside indexed ranges, last function ends
  at the cave start, 396 zero bytes, no literal refs, no code-scoped
  branches into window or cave.
- **Assembly & decode:** clang-assembled patch is 30 words (28 patch words + relocated word + branch-back);
  capstone (second decoder) decodes all 30 with the designed mnemonics;
  the first 29 words match the expected encodings exactly; the relocated
  word equals the stock word; write-set `{r0,r1,r2,ip}`; no `BL`;
  branch-back and site-`B` encodings land on `0x4041CD54`/cave;
  L1 section `0x413` descriptor is a mapped section.
- **Emulation — stock vs patched:** stock draw is Provia (0)
  in every case; patched follows the bitfield for all 7 pairs
  (`0x120→2, 0x200→1, 0x600→3, 0x700→7, 0x800→5, 0xA00→6, 0xB00→4`) and
  all 5 early-arm values (`0x310→0xC, 0x500→8, 0x501→0xA, 0x502→9,
  0x503→0xB`); fallbacks leave stock for pb=0, wrong families
  (`0,0x1234,0x8001,0xFFFF`), wild pb outside the section, and unmatched
  bitfields; the advanced case with `fam ∉ set` is refused (scope limit),
  while the advanced case with `fam ∈ set` decodes via the converter
  (validated in prose by T-381 §2; add one emulation case
  `make_pb(0x8000, 0x120, p48=1, p4c=0x100000)` → `0xD` to the build-phase
  test — corrected 2026-12-11, P1-1); `buf+0xC0` neutrality for 4 families.
- **Mutants that bite:** M1b (dead `+0x5C` gate — stills always
  have `+0x5C=0`), M2 (wrong slot `0x40E0F520` — valid case fails), M3
  (converter offset `0x1A0→0x1A1` — gate reads 0), M4 (converter value
  `0x29→0x2A`), M5 (patch section base `0x413→0x414` — valid pb refused),
  M6 (patch family value `0x8000→0x8001`). Each mutant flips a checked
  outcome; none is a branch-only mutant (address/base discipline).

**What emulation does not prove:** on-camera behaviour, L1-descriptor
behaviour at runtime, the SNAP2 alternative, and the update-menu
separation (§4.3) — all named as open below. The converter model
transcribes the pool-relative advanced entries from the bytes for the one
advanced case tested (`0x100000`, a plain immediate); the other advanced
values are not relied on.

---

## 8. Open questions — and the one the validator should attack first

| # | Question | Why it matters | Resolver |
|---|---|---|---|
| **OQ-1 (attack first)** | **Is the widened family gate (§2.3) the right gate — i.e. should the early-arm families be in scope at all, and is `[pb+6]` (tag `0x1003`) the right tag-content signal, given the brief's literal `0x8000`-only gate?** | It decides which photos the patch fixes. If the early-arm values never occur in stills from this camera, the widened gate is harmless dead code; if they do, the literal gate would leave them Provia. Either way the *stated* gate must match the *built* gate. | Writer domain derived 2026-12-11 (§2.6): the early families name the art-filter/sepia sims (AR_S/AR_R/AR_Y/AR_G/SE). Validator: attack §2.3's family set against the converter bytes; owner: whether advanced photos are in scope (OQ-5 — gate already decodes advanced iff `fam ∈ set`). |
| OQ-2 | Make/identity: does the physical lever produce `MSG_KEY_L2`? | Decides whether this site is the fix at all (the NOBUILD condition). | Silego source→key map or one owner-gated observation. |
| OQ-3 | Update-menu separation (§4.3, PROVISIONAL). | Requirement (i)'s second half is unproven. | Trace the update-menu view/message chain to `FUN_4041AB6C`. |
| OQ-4 | PB staleness: can `pb` hold a previous photo's values at the review moment (the parse in the arm is for *this* open, but the slot is a single global)? | A stale pass would draw the previous photo's sim. | The arm's parse-before-draw order bounds this for the L2 path; a live observation would settle it. |
| OQ-5 | Advanced family in scope? (§2.3, corrected) | The built gate already decodes advanced iff `fam ∈ set`; the owner is noting, not choosing, that behaviour. | Owner decision. |
| OQ-6 | The full advanced mapping's pool-relative entries (`0x4056207C/0x405620FC` pools) were transcribed, not exhaustively emulated. | Only matters if OQ-5 widens the gate. | Resolve the two pool words and extend the emulation. |

**Grades proposed (lead promotes):** slot reconciliation (converter +
still parser share `*(0x40E0F51C)`) **CONFIRMED**; T-342 §4 split
**REFUTED**; copy-set derivation (marker only) **CONFIRMED**; trampoline +
cave mechanics **CONFIRMED-scoped**; boot separation **CONFIRMED-scoped**;
update separation **PROVISIONAL**; "this patch fixes the lever bug"
**UNKNOWN** (conditional on L2).

**Handoff:** design doc `research/patches/T-379-lever-fix-design.md`;
test `tests/t379-lever-fix-design.py` (109/109). Strongest sections: §1
(the slot derivation is byte-complete and refutes a CONFIRMED claim with
its own citations) and §3 (the cave choice is the cleanest slack in the
image). Weakest: §4.3 (update menu still PROVISIONAL) and the gate-shape
deviation in §2.3 (attack first, OQ-1). **No build has been performed and
none is authorised by this document.**


---

## 9. On-camera verification requirements (design-time, P1-4 — not a protocol)

This subsection states **requirements** for any Tier-3 flash proposal;
the protocol itself (exact photo/sim selection, go, session plan) belongs
to that proposal. The requirements exist so the Tier-3 author cannot
invent a weak single-photo check.

**Protocol shape (required):** a **two-photo sequence** with different
sims back-to-back (separates intended success from stale-passing, §6(b2)),
**including a live-config-mismatch photo** (current live sim ≠ photo sim;
separates the fix from the B/C/D live-config family — the 2026-12-07
discriminator's structure). Verification photos must have their
MakerNote families (`[pb+6]`/`[pb+0x5E]`, §2.6) confirmed **in-scope**
before the go; the exact photo/sim selection belongs to the Tier-3
proposal.

**Pre-declared readings:**

| # | Observation | Reading |
|---|---|---|
| (i) | In-scope photo, own sim shown | **The fix works** (in that case). |
| (ii) | In-scope photo, still Provia | The lever is not L2, or the patch failed — **report, do not conclude** (INCONCLUSIVE for the mechanism). |
| (iii) | Out-of-scope photo family (`fam ∉ set`, incl. unmatched bitfield), still Provia | **Expected per the scope statement, not a failure.** |
| (iv) | The **wrong** sim shown | The stale-passing case (§6(b2)) — **report**; it is not SUCCESS and not stock. |

A single-photo own-sim observation is **INCONCLUSIVE by construction**
(stale-pb and live-config coincidence remain open).


*Offline, design-only. The lead owns canonical grades and the Linear record.*
