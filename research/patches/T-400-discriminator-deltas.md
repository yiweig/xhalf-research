# T-400 — DESIGN DELTAS: the flash-based discriminator on the validated T-379 fix (XHF-636)

> **Status: DESIGN DELTAS ONLY — NO BUILD.** Nothing has been created under
> `build/`, no APP byte has been changed, no payload or image exists from
> this task, no camera/USB/live work, no Linear writes. The owner's stop
> (2026-12-12) is explicit: nothing builds until the first flash (the
> T-396/T-377 2.00.07/2.00.08 pair) has succeeded. This document is an
> addendum to the author's own prior design
> (`research/patches/T-379-lever-fix-design.md` @ `5d1acca`, edit pass
> @ `2a819ef`, validated by T-381 @ `5f240c1`, 136/136). **No new patch
> semantics** are introduced except where a delta below forces one
> (none does — §1–§5 restate the validated trampoline/cave/body verbatim).
> It is not presented as working: the flashed fix's on-camera behaviour is
> **UNKNOWN** until built, independently validated, and run under an owner go.

**Task:** T-400 (Linear XHF-636, team XHF), patch-engineer, 2026-12-12.
**Owner's direction (2026-12-12):** the lever identity is decided by a
*flash-based discriminator* after the first flash proves the pipeline: the
T-379 fix built as its own image at **2.00.09**, executing only in the L2
arm, with the revert **2.00.10** built alongside. Three outcomes (owner's):
L2 dead ⇒ the patch never runs (no change); L2 live ⇒ the lever shows the
correct film sim; L2 live-and-faulty ⇒ it fails only on a lever press, and
the menu reflash recovers. This delta designs each of those images, closes
the update-path exclusion (the open OQ-3 from T-381), states the outcome
space with its ambiguity, and rests the execution plan.

**Inputs (hash-verified in-script via `xhalf.load_slice`, this task's
script §6):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (T-396 pin) |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL** (inherited) |
| Index | `research/tooling/firmware-2.00-app-index.json` (direct `BL`/`BLX(imm)` only; 38.5% of slice bytes covered — T-392 §1) |
| Prior design | T-379 @ `5d1acca` (trampoline `0x4041CD50` → cave `[0x40E38274,0x40E38400)` → 29-word body + branch-back; gate `pb=*(0x40E0F51C)` non-null ∧ L1 section `0x413` ∧ `[pb+6] ∈ {0x8000,0x310,0x500,0x501,0x502,0x503}`; single store `[buf+0x1A0]=0x29`; stock fallback) |
| Validation | T-381 @ `5f240c1` (136/136; boot CONFIRMED-scoped, update PROVISIONAL — OQ-3, closed here §2) |
| Build conventions | T-396 builder `scripts/images/t396_build_both.py` (manifest `research/images/t396-build-manifest.json`; V1/V2/V3 sites, `0x1FC` correction, protected regions) |
| Version gate | T-392 @ `34bcf63` + T-393 @ `dbb75d6` (SAME-VERSION-REFUSES; numeric `(major,minor,rev)`; mutants) |
| Version readers | T-395 @ `db1d79a` (CurrVer census; BT still `2.0006`; update screen `2.00` only) |
| Input path | T-383 @ `3fcd436`-lineage (key→arm table), T-385 @ `95604a7` + T-386 @ `b15ca2a` (Silego = EV/step; L2 wire `0xF0000015` direct; sole literal/comparator; P6 held-but-compressed) |
| Identity campaign | T-383→T-398 settled: keep-L2 the only named candidate; L2-dead strengthened-but-unconfirmed; static routes exhausted (T-397 @ `3fcd436`, T-398 @ `6475591`) |
| Flash plan context | T-377 Rev 2 @ `cfa16c3` (first flash = exactly mod 2.00.07 then revert 2.00.08; next mod 2.00.09/new build/review/go) |

All ranges are `[start, end)`, end-exclusive. **Offline evidence:**
`scripts/patches/t400_discriminator_deltas.py` — **101 PASS, 0 FAIL**
(exit 0). Reproduce: `.venv/bin/python3 scripts/patches/t400_discriminator_deltas.py`.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| **Version-space extension** | Fix = stock + L2-arm patch only + bumps to **2.00.09**; revert = stock + bumps to **2.00.10** only. Same three V-sites as T-396 (V1 FFSD digit, V2/V3 CurrVer immediates) + recomputed `0x1FC`. **No OFF→ON edit** (T-388 range must stay byte-identical). Rev-10 encoding is `'A'`/`#10`, not `"10"` (§1.1). Diff maps: fix 6 ranges / revert 4 ranges (§1.2). | **CONFIRMED (design)**; built hashes UNKNOWN (no build) |
| **Ladder** | Fix 9 installs over running 6/7/8; revert 10 installs over fix 9 (and 6/7/8); equals and downgrades refuse. One-way, as T-396. | **CONFIRMED** (T-393 tree on the new immediates) |
| **Boot/update exclusion (OQ-3)** | **CLOSED to CONFIRMED-scoped** (the same grade T-381 gives boot): the full version-up view/message chain is traced link-by-link (§2); every direct `BL` in it, every message/view dispatch in it, and the sole-branch/sole-literal facts jointly show `MSG_KEY_L2` cannot reach the L2 arm on that chain. Remaining gap named exactly (§2.5): indirect `BLX` (node `+0x20`/callback) + unindexed/unheld producer — the identical blind spot boot already carries, not a new one. | boot CONFIRMED-scoped (restated) / update **CONFIRMED-scoped (was PROVISIONAL)** |
| **Outcome space** | (i) correct sim ⇒ L2 live ∧ fix works; (ii) still Provia ⇒ **L2 dead OR gate never passed** (ambiguity stated plainly; MakerNote pre-flight resolver named §3.2); (iii) fault on lever press ⇒ L2 live ∧ patch faulty, confined to the lever press by §2, menu-reflash recovery. Wrong-sim (stale-pb, T-379 §6(b2)) is a fourth observation, pre-declared not-success (§3.3). | — |
| **Flashed-fix failure modes** | Runtime fault confined to the L2 arm (§2); build/verifier fault is a separate class (boot loop, H13 — §4.3). First stage, NAND header, UPD/HDRs/trailer untouched; sizes unchanged. Cannot be disabled without reflashing (restated). | — |
| **Execution plan** | Resting: build (T-396 machinery) → executed-verifier review on the new hashes → plan-critic → Tier-3 request — **all after the first flash**, per the owner's stop (§5). | — |

**One sentence for the lead:** the discriminator is the validated T-379
patch flashed at 2.00.09 with a 2.00.10 stock-content revert, and the
update-menu trace that was the last provisional link in its confinement
argument is now closed to the same scoped grade as boot — so a lever-press
fault cannot take the update menu (hence the recovery) with it.

---

## 1. The version-space extension (delta 1)

### 1.1 The two images, exactly

**Fix image (2.00.09)** = stock container with *only* these declared edits:

1. the T-379 L2-arm patch, verbatim (no semantic change — T-379 §2–§3):
   the one-word trampoline at `0x4041CD50` (`B cave`) + the 30-word cave
   body at `[0x40E38274, 0x40E38274+120)` (relocated `ldr r3,[r4]` +
   28-word gate/store body + `B 0x4041CD54`); and
2. the consistent version bumps to **2.00.09** at the same three sites as
   the T-396 build's map (T-396 builder header; T-392 §3/T-395 §2):
   V1 (container `FFSD_BRN` rev digit), V2 (`CurrVer` struct immediate),
   V3 (`CurrVer` compare immediate); and
3. the recomputed `0x1FC` correction word (32-bit additive sum over
   `[0, u32@0x10)` == 0, two independent implementations, T-396 §step 4).

**Revert image (2.00.10)** = stock container with *only* the bumps to
**2.00.10** at V1/V2/V3 + the recomputed `0x1FC`. No patch ranges, no
OFF→ON.

**NO OFF→ON edit in either image.** The T-388 edit
(`1F 01 → 69 03` at APP `0xBDCD74`, container `[0x09BC0A94,0x09BC0A96)`)
must remain **byte-identical to stock (`1F 01`)** in both. The
discriminator's effect is the lever's film-sim display, not the AUTO
POWER OFF label; carrying the T-388 edit would confound the outcome
(the sixth option cell would change on a screen the lever never touches)
and would break the diff-map assertion. The builder must refuse any
changed byte in that range (script check E).

**Rev-10 encoding (the one new encoding fact the validator must confirm).**
The `FFSD_BRN` version is parsed as hex nibbles (T-392 §3.2, T-393 §1:
`rev = hi·16 + lo` from the string `v2.0x00.0x06`). Rev 9 is the single
digit `'9'`; rev 10 is the single nibble `'A'` (`0·16+10`), i.e. the
string becomes `v2.0x00.0x0A` — same length, one byte changed. It is
**not** the two characters `"10"` (that would change the block length and
every offset after it, and would parse as `0x10`=16 if mis-placed). The
`CurrVer` immediates are the *numeric* revs `#9` / `#10`:
`mov r2,#9` / `cmp r3,#9` for the fix, `mov r2,#10` (`0xE3A0200A`) /
`cmp r3,#10` (`0xE353000A`) for the revert. Consequence for display
(T-395 §§4–5, cited not re-derived): the firmware-update screen still
formats major.minor only (`2.00`); the offer line reads the *candidate*
container and will show `2.0009` / `2.000A` (hex `%02x` rev); the
Bluetooth `DscFwVersion` handshake still reports `2.0006` (its own copy,
untouched by V1–V3); `COLDDATA.BIN`, EXIF/XMP and the boot log likewise
stay at their stock copies. The builder's read-backs must assert the
*numeric* parse `(2,0,9)` / `(2,0,10)` and the instruction immediates
`#9`/`#10` — not a literal `"2.00.10"` string anywhere.

### 1.2 Diff-map shapes (the exact classes, per T-396 manifest conventions)

Container offsets are `APP_OFF (0x08FE3D20) + APP-file-offset` (T-339/F117;
header word `0x1C` = `0x8FE3D20`, T-392 §6). Stock bytes are re-read from
the hash-pinned slice in the script (checks E/E2); new bytes are the
declared values. The builder must assert the built image differs from
stock in *exactly* these ranges (every other byte identical, `cmp -l`
style as T-396 §1a) and record the manifest in the T-396 shape
(`research/images/t396-build-manifest.json` conventions: `diff_map`,
`correction_word`, `currver_readback`, `checksum_site_guard`,
protected-region blocks).

**Fix (2.00.09) — 6 ranges:**

| # | Container `[start,end)` | APP VA / file | Stock → New | Class |
|---|---|---|---|---|
| F0 | `[0x000001FC,0x00000200)` | — (P0) | stock word `0x03B263C0` → recomputed (value depends on the summed deltas; builder computes, validator re-sums) | correction word |
| F1 | `[0x08FE46C0,0x08FE46C1)` | VA `0x400009A0` / file `0x9A0` | `'6'` (`0x36`) → `'9'` (`0x39`) | V1 FFSD rev digit |
| F2 | `[0x09469DB4,0x09469DB5)` | VA `0x40486094` / file `0x486094` | `E3A02006` → `E3A02009` (low byte `06→09`) | V2 CurrVer struct imm |
| F3 | `[0x09469F48,0x09469F49)` | VA `0x40486228` / file `0x486228` | `E3530006` → `E3530009` (low byte `06→09`) | V3 CurrVer compare imm |
| F4 | `[0x09400A70,0x09400A74)` | VA `0x4041CD50` / file `0x41CD50` | `E5943000` (`ldr r3,[r4]`) → site `B` word `0xEA286D47` (computed §2/T-379 §7; lands on cave) | trampoline (1 word) |
| F5 | `[0x09E1BF94,0x09E1C00C)` | VA `0x40E38274` / file `0xE38274` | 120 B all-zero → 30 patch words (29 T-379 encodings + branch-back `0xEAD79299` landing on `0x4041CD54`); 276 B of the 396 B cave remain zero | cave body (30 words) |

**Revert (2.00.10) — 4 ranges:**

| # | Container `[start,end)` | Stock → New | Class |
|---|---|---|---|
| R0 | `[0x000001FC,0x00000200)` | → recomputed | correction word |
| R1 | `[0x08FE46C0,0x08FE46C1)` | `'6'` → `'A'` (`0x41`; parses to 10) | V1 |
| R2 | `[0x09469DB4,0x09469DB5)` | `E3A02006` → `E3A0200A` | V2 |
| R3 | `[0x09469F48,0x09469F49)` | `E3530006` → `E353000A` | V3 |

No other range changes in either image. In particular: the T-388 range
`[0x09BC0A94,0x09BC0A96)` is **not** in either map and must read `1F 01`
in both built images; P1 UPD `[0x00000200,0x000A2C00)`, P2 HDR1, P3 HDR2,
P8 HDR3, P10 trailer and P0 header `[0,0x1FC)` are byte-identical to stock
(T-396 protected-region rule); image sizes unchanged (no size/header field
is implicated — the cave choice needs no size change, T-379 §3.2).

The fix map's cave range is stated as a *whole-range* class (120 B) rather
than a per-byte run list, deliberately: the builder's assertion is
stronger than a run count — the 120 B must equal the assembled patch
word-for-word (the 29 clang encodings of T-379 §7 plus the computed
branch-back), the stock cave must be all-zero before editing (fail-closed,
T-379 §3.2), and the remaining 276 B must stay zero. Any other diff is a
build defect (T-379 §6(e)).

### 1.3 The ladder check

Gate (`SetupMenuVersionUpCheck`, `0x40485F08`; T-392 §3.3/T-393 §2): for
`major=2, minor=0`, `NewVer.rev <= CurrVer.rev` (the running APP's
immediate) → `OlderVer` (return 1, no worker); else OK (return 0). The
running APP's `CurrVer.rev` is its own V3 immediate.

| Running → New | Verdict |
|---|---|
| 2.00.06 (stock) → fix 2.00.09 | **OK** (9 > 6) |
| 2.00.07 (first-flash mod) → fix 9 | **OK** (9 > 7) |
| 2.00.08 (first-flash revert) → fix 9 | **OK** (9 > 8) |
| fix 9 → revert 10 | **OK** (10 > 9) |
| fix 9 → fix 9 / revert 10 → revert 10 (equal) | OlderVer (refused) |
| revert 10 → fix 9 / fix 9 → stock 6 (downgrades) | OlderVer (refused) |

So **the fix (9) installs over any prior state** the camera can be in
after the first flash (6 if the first flash never ran, 7 or 8 if it did —
all older than 9), and **the revert (10) installs over the fix**. The
offer display (`0x4048A2F0`, T-392 §5) performs no version comparison and
can be shown for any of these; the refusal, if any, appears at the install
gate — the hand-check false-green stands and the Tier-3 proposal must not
treat "offer shown" as "will install" (T-393 §3).

---

## 2. Boot / update-path exclusion — CLOSED (OQ-3) (delta 2)

This section closes the T-381 §4 open item: *"a view/message-chain trace
from the update menu … proving `MSG_KEY_L2` cannot reach `FUN_4041AB6C`
from that chain."* The trace below is bounded and byte-cited; every link
is re-derived by this task's script (checks A–D2, 101/101). The grade is
**CONFIRMED-scoped** — the same scoped grade T-381 already gives the boot
half — for the reason stated in §2.5 (indirect calls + unindexed code).
It is not an unscoped "never, under any runtime condition": no static
trace over a 38.5%-indexed slice can be, and this design does not pretend
otherwise. Within its scope it is complete: it covers the *whole*
version-up view/message chain the brief names (view `0x0e`, the
`SetupMenuVerUp*` flow, the install gate, the flash worker), not a sample.

The confinement argument in one paragraph: the L2 arm is entered by
exactly one branch in the entire slice, taken only when the UI message
word equals `0xF0000015` (link 1); the boot chain never calls the
dispatcher that owns that branch (link 2); and the version-up chain
never calls that dispatcher, never posts or compares `0xF0000015`
(except the AFLAMP comparator, which routes it to its own arm), and its
own message/view dispatches enumerate id sets that exclude `0xF0000015`
(links 3–7). A fault in the patched arm therefore needs the L2 arm to
run, and the L2 arm needs a `0xF0000015` message delivered to
`FUN_4041AB6C` — which the update chain does not do.

### Link 1 — The arm's sole entry: one branch, one message word

`FUN_4041AB6C` (dispatcher, entry `0x4041AB6C`) dispatches on the message
id in `r0`. The L2 arm:

```
0x4041ABE4  ldr r3,[pc,#0xF3C]   ; pool 0x4041BB28 = 0xF000001B  (script A)
0x4041ABF4  sub r3,r3,#6         ; E2433006 -> r3 = 0xF0000015
0x4041ABF8  cmp r0,r3
0x4041ABFC  beq 0x4041C8CC       ; L2 arm head (sole branch, below)
```

(T-379 §4.1/T-378 §1.1; T-385 §5.1 — the `sub #6` is pool sharing with
the adjacent `0xF000001B` arm, not a base transformation; re-derived
here.) A whole-slice `B`/`BL`/`BLX(imm)` scan (own `imm24` arithmetic,
script A) finds **exactly one** branch targeting `0x4041C8CC`:
`0x4041ABFC`. There is no other entry — in particular no function-pointer
entry *into the arm head* exists as a direct branch target, and the arm
head is inside the dispatcher function, not a function entry of its own.
The arm is therefore reachable **only** as `FUN_4041AB6C(0xF0000015, …)`.

The word `0xF0000015` occurs **exactly once** in the whole APP slice, as
a 32-bit word: the pool at `0x405DBBC4`, loaded by the AFLAMP/reflash
dispatcher `FUN_405DB640` at `0x405DB698` (`ldr r3,[pc,#0x524]`) and
compared at `0x405DB69C` (`cmp r0,r3`), whose `beq @0x405DB6A0` branches
to `0x405DB6B4` — **that dispatcher's own AF-lamp arm**, not to
`FUN_4041AB6C` and not to `0x4041C8CC` (T-379 §4.3; T-385 §5.2;
re-derived here). So the slice's only consumer-side occurrence of the
L2 word routes it *away* from the L2 arm. (No producer of `0xF0000015`
exists in the held uncompressed APP/UPD — T-385 §5.2/T-386 §4, censuses
of 702 posts, MOVW/MOVT, add/orr, whole-container; the producer, if any,
is in compressed P6 or an unheld agent — see §2.5. That is an identity
blind spot, not an exclusion gap: whoever posts the word, it still must
arrive at `FUN_4041AB6C` to reach the arm, and links 3–7 show the update
chain does not deliver it there.)

### Link 2 — Boot: no boot caller of the dispatcher (restated, strengthened scope)

The boot chain is ROM → first stage (UPD) → APP `+0x200` trampoline →
backdoor verifier `0x40000338` → reset → APP init (checkpoint 3 §3.2–3.3;
T-336 §4.3). The trampoline is straight-line with **zero `BL`s**:

```
0x40000200..0x40000228  mov/orr/strb/movw/movt (device-state setup)
0x4000022C  b 0x40000338   ; the verifier (script B)
```

The verifier prologue (`0x40000338..0x40000380`) `BL`s only its in-image
helper (`0x4000081C`); neither it nor the trampoline calls `FUN_4041AB6C`.
The dispatcher's **indexed callers are exactly**
`[FUN_4041AB6C (self), FUN_40421250 (DoSnapOneEvent context),
FUN_40422F28 (ViewCreate), FUN_40425898 (LeaveUIViewGroup)]`
(T-379 §4.1; re-derived here from the index) — UI/view functions, none a
boot or update function. No step of the boot chain is a UI message
dispatch. **Grade: CONFIRMED-scoped** (indexed callers; the same index
caveat as every link below). A corrupted L2 arm therefore cannot affect
boot, and (T-379 §2.5) the patch cannot stop the APP before USB/PTP
comes up: the arm executes only inside a UI message arm long after boot.

### Link 3 — The view dispatcher: view `0x0e` and view `0x10` blocks

The `dosd` view dispatcher `FUN_4066C888` (entry `0x4066C888`) selects on
`[r4+4]` (the view id, `r5`):

```
0x4066C8C0  cmp r5,#0x0E          ; E355000E
0x4066C8C4  beq 0x4066D720        ; view 0x0e block (script C)
0x4066C960  cmp r5,#0x10          ; E3550010
0x4066C968  b   0x4066D750        ; view 0x10 block
```

(T-392 §2 — the T-377 census's "view 0x0e" block; the `SetupMenuVerUp*`
drawers actually live in the view `0x10` block.) The blocks, decoded:

- **View `0x0e` `[0x4066D720,0x4066D73C)`** — six instructions, no compare,
  no version (T-392 §2; re-derived): `mov r0,#0x14; bl 0x401FF9D4;
  mov r1,#0; ldrb r0,[r4,#0xC]; mov r2,r1; bl 0x4022C11C;
  bl 0x401FD800; b 0x406714E0`. Its direct `BL` set is exactly
  `{0x401FF9D4, 0x4022C11C, 0x401FD800}`; its callees' indexed callees
  also contain no dispatcher/`PB_Draw` (script C).
- **View `0x10` `[0x4066D750,…)`** — `memset`s a local struct, writes the
  fixed bytes `[+3]=1,[+4]=1,[+7]=1,[+8]=2` (`0x4066D764–0x4066D77C`,
  T-392 §2), then sub-dispatches on `[r4+8] ∈ {0..5}` through the jump
  table at `[0x4066D798,0x4066D7B0)` =
  `{0x4066D7B0,0x4066D7C4,0x4066D7D8,0x4066D7EC,0x4066D800,0x4066D810}`
  (re-derived). Each stub's first `BL` is one `SetupMenuVerUp*` drawer:
  Init `0x4058E380`, VerMsg `0x4058E69C`, PowerMsg `0x4058E990`,
  Process `0x4058EBD0`, ProcessCB `0x4058EEE0`, Done `0x4058EFCC`
  (T-392 §2; script C — the last stub's window also contains the common
  exit `BL 0x401FD800 @0x4066D820`, accounted for, not a drawer). The six
  drawers *display* the fixed locals (format strings `": %X.%02X"` /
  `": %X.%02X -> %X.%02X"`, T-392 §2); they do not parse or compare a
  version and do not dispatch UI messages. **Each drawer's indexed
  callee set contains no dispatcher, no `PB_Draw` (`0x405621D4`), no
  converter (`0x40561F64`) and no FSIM drawer** (`0x402294D4`, script C)
  — the drawers' callees are the OSD/text layer (`0x401FA20C` family,
  T-377 §2.3). The whole `FUN_4066C888` function *does* have other
  callees (it is the debug `dosd` dispatcher with ~279 callees,
  including the FSIM drawer for *other* views) — which is exactly why the
  trace is done at block granularity: the `0x0e`/`0x10` blocks and their
  drawers, not the containing function, are the update menu's view chain.

### Link 4 — The install gate and both install callers

`SetupMenuVersionUpCheck` (`0x40485F08`, self-named
`0x40BA8822`, T-392 §3) runs the environment pre-checks, builds
`CurrVer = (2,0,6)` from immediates (`0x40486090–0x404860AC`, script D),
parses `NewVer` from the candidate container's `FFSD_BRN` block (header
word `0x1C` → `+0x984`, T-392 §3.2/§6), and takes the `OlderVer` branch
on `NewVer <= CurrVer` (T-392 §3.3/T-393 §2). Its indexed callee set
contains **no dispatcher/PB_Draw/converter** (script D).

Both install callers gate on its return before the worker (T-392 §4):

- `FUN_404869CC` (UI handler): `bl 0x40485F08 @0x40486B8C`;
  `subs r4,r0,#0 @0x40486B90` (`E2504000`); `beq 0x40486BC8 @0x40486B94`
  → Process drawer + `bl 0x40485D00` (worker) `@0x40486BE0`; nonzero →
  Fail drawer `0x4058F254`, **no worker**. Its direct `BL` set (script D)
  includes the check and the worker and **no forbidden target**.
- `SetupMenuVersionUpHandler` (state machine, `0x40498A40` — unindexed as
  a function entry, decoded directly here): it first calls the
  skip-check sibling `0x404862C8` (`bl @0x40498E78`, T-392 §4), then the
  full check (`bl 0x40485F08 @0x40498ED0`, state 1; and `@0x40499048`,
  state 2); `cmp r6,#0 @0x40498F5C; bne 0x40498F8C @0x40498F60` sends a
  nonzero return to the `OlderVer` message `0xF6000032` (`@0x404990A0`)
  with states 2/3 never set; state 3 (`@0x404990A8`) is the only place
  that calls the worker (`bl 0x40485D00 @0x404990E0`), reachable only
  after both checks returned 0. Its **own message dispatch**
  (`[0x40498A40,0x40498B48)`, script D2) compares `r5` (the incoming
  message id) against the small-id family
  `{0xF000000F, 0xF0000006, 0xF0000005, 0xF0000003, 0xF0000001,
  0xF0000007, 0xF0000009}` (immediates) and pool-loaded values
  `{…, 0xF6000032, 0xF1000035/36, 0xF0000017, …}` — **`0xF0000015` is in
  neither set** (script D2, both enumerations asserted). Its direct `BL`
  set over `[0x40498A40,0x40499120)` includes the check (≥1) and the
  worker and **no forbidden target**.

So neither install caller forwards a message to the dispatcher, and the
state machine — the update menu's message handler — does not even
*recognise* `0xF0000015` as a message id. A `0xF0000015` word delivered
to the update handler (whoever posted it, §2.5) falls through its
dispatch to the default arm (`0x40498B48: mov r0,#0`), not to
`FUN_4041AB6C`.

### Link 5 — The flash worker, the card-ISP entry, and the engine

Worker `0x40485D00` (`"Setup_FwUpgradeProcess"`, T-392 §4): direct `BL`s
include the card-ISP entry `bl 0x405ADE18 @0x40485E70` and **no forbidden
target** (script D). Card-ISP entry `0x405ADE18`: `bl 0x405F94B4 /
0x405F94C0 / 0x40008D10; b 0x405F9B04` — no forbidden target (script D).
The APP CardUpdate engine (`0x405EFDDC`, T-392 §4/T-119) is reached
through that entry; T-119's bounded windows (`[0x5AE02C,0x5AE30C)`,
`[0x4048A3E0,0x4048A520)`) show the engine's gates are magic, additive
sum, storage type and size — no version check, and (this task) no
dispatcher call in the worker/ISP direct `BL` sets. The engine itself
performs no UI message dispatch on any traced link.

### Link 6 — The offer display (the hand-check path)

The `"Update to FW Ver… / Press [PLAY]"` offer (`0x4048A2F0`, message
`0xF6000031`, T-392 §5): in `[0x4048A3E0,0x4048A520)` it `bl 0x405AE02C`
(container verifier) `@0x4048A434`, tests verifier status `== 2` and the
SD-card flag, and calls the version getters `0x405AE370/380/390` — **no
version comparison, no dispatcher call** (script D: the block's direct
`BL` set includes the verifier and no forbidden target). The verifier
`FUN_405AE02C` opens `H:\FW_TEMP.DAT`, seeks via header word `0x1C`,
scans for `FFSD_BRN:`, checks `KC36D10`, parses the version, and returns
2 on project match (T-392 §§5–6; its indexed callees contain no
forbidden target, script D). The offer's *sender* (`FUN_4048A278`,
`ldr r0,=0xF6000031 @0x4048A2C0`, T-392 §5) has no direct `BL` caller —
its ordering against the install check remains UNKNOWN (T-392 §5/§9) —
but that uncertainty is about what the owner *sees*, not about the arm:
the offer block's `BL` set is clean either way, and the install gate
(link 4) still refuses before the worker.

### Link 7 — The AFLAMP sole literal (already in link 1, restated as a link)

The slice's only `0xF0000015` word (`0x405DBBC4`) is compared by
`FUN_405DB640` and branched to `0x405DB6B4` (its own arm: AF-lamp toggle
via `bl 0x40585024`, script A/`§2` decode). `FUN_405DB640`'s indexed
callee set contains no dispatcher/`PB_Draw`. The one place in the slice
that *names* the L2 word therefore provably does not dispatch it to the
L2 arm — it consumes it itself.

### 2.5 Grade, scope, and the remaining gap — named exactly

**Grade: update separation CONFIRMED-scoped** (upgraded from
T-381's PROVISIONAL). Boot stays CONFIRMED-scoped (link 2). "Scoped"
means, exactly:

1. **Indexed direct edges.** Callees/callers are the T-108 index's direct
   `BL`/`BLX(imm)` edges over the indexed 38.5% of slice bytes. "No
   dispatcher callee" means in that graph (plus the hand-decoded direct
   `BL` sets of the unindexed state-machine range, script D2).
2. **Indirect calls are counted, not excluded.** The worker contains
   indirect `BLX` (2, callback `blx r4` — script D) and the state
   machine contains indirect `BLX ip` (5, view-node `+0x20` dispatch —
   script D2). A target loaded from a view node (`[r3,#0x20]`) or a
   callback struct (`r4`) cannot be resolved from the bytes alone, so
   this trace does **not** prove those indirect targets are not the
   dispatcher. It proves the *direct* and *message-specific* facts
   (links 1, 4, 7) that make such a routing require a node/callback
   installer to have installed the dispatcher as an update-view handler
   with a `0xF0000015` message — for which the installer census
   (T-397 outcome (iv), T-398 §3: no SNAP2/update-reachable film-drawer
   node on a strong edge) found no evidence, and which the state
   machine's own id enumeration (link 4) contradicts for direct
   message routing. This is the same blind-spot shape boot already
   carries (T-381 §4: "the D1 lesson"), not a new one introduced here.
3. **The producer is still UNKNOWN** (T-385/T-386: compressed P6 or an
   unheld agent, or a dead arm). This trace does not need the producer:
   it shows the update chain does not *deliver* the word to the
   dispatcher (links 4, 6) and the boot chain does not call the
   dispatcher at all (link 2). If the producer posts `0xF0000015`
   during the update menu, the update handler ignores it (link 4).
4. **Unindexed view code.** The `dosd` dispatcher is ~3,000
   instructions; only its `0x0e`/`0x10` blocks were traced (link 3).
   Other views' blocks were not — they are not the version-up menu's
   chain. The offer sender's indirect caller (link 6) is likewise
   outside the traced blocks.

Within those bounds, OQ-3 is closed: the bounded trace the T-381
validation named as the closer ("a view/message-chain trace from the
update menu … proving `MSG_KEY_L2` cannot reach `FUN_4041AB6C` from
that chain") has been done, link by link, over the full chain the brief
names. The owner's fix requirement (i) — a bad patch can misbehave only
on a lever/key message in normal UI operation, never on boot or the
update menu — now rests on two CONFIRMED-scoped halves instead of one
CONFIRMED-scoped and one PROVISIONAL. The flash gate still needs the
identity to close (the discriminator *is* the closer — §3) and the
executed-verifier review on the built hashes (§5); this section closes
only the *confinement* half.

---

## 3. The outcome space, with its ambiguity stated (delta 3)

The flashed fix executes **only** in the L2 arm (§2). Three observations
are possible on a lever press in review (the T-379 §9 two-photo protocol
shape is carried forward into the Tier-3 proposal; this section states
the readings, not the protocol). All three assume the verification
photos are pre-flighted in-scope (T-379 §9: MakerNote families confirmed
before the go — see §3.2).

### (i) The lever shows the photo's correct film sim

**Reading: L2 live AND the fix works.** The arm ran (so the lever
produces `MSG_KEY_L2`), the gate passed for this photo, and the
converter drew the photo's own sim. The identity is resolved and the fix
is proven in one flash — the discriminator's intended outcome. It also
proves the trampoline/cave/store mechanics end-to-end (a mis-encoded
branch-back or a wrong store offset would not produce the correct sim,
T-381 PM1–PM6).

### (ii) The lever still shows Provia

**Reading — stated plainly: L2 dead OR the patch's gate never passed.**
The discriminator does **not** separate these. Provia is also the stock
fallback for every gate failure (pb null, wrong L1 section, wrong
family, unmatched bitfield — T-379 §2.3), so a dead arm (the patch never
runs) and a live arm whose gate refuses are *observationally identical*
on this test. This is the same INCONCLUSIVE shape as T-379 §9 reading
(ii) ("report, do not conclude") and it must be pre-declared as such in
the Tier-3 proposal: **outcome (ii) proves neither L2-dead nor
gate-failed, and must not be reported as either.**

**Named resolver (one follow-up analysis).** The gate's inputs at the
review moment are `pb = *(0x40E0F51C)` (populated by the arm's own parse
`BL 0x404470BC @0x4041C984` before the draw, T-379 §6(b1)), its L1
section, and `[pb+6]`/`[pb+0x5E]` (tags `0x1003`/`0x1401`, written by the
still parser into the same slot, T-379 §1.2). The resolver is a
**MakerNote pre-flight replay for the exact verification photo**: extract
tags `0x1003`/`0x1401` from the test photo file *before* the go (the
T-379 §9 requirement), replay parse→gate→converter offline (the T-379
emulation harness, 109 checks) over those tag values, and show the gate
*passes* for that photo. If the pre-flight passes and the flashed camera
still shows Provia, gate-failed is excluded for that photo (the parse in
the arm writes the same tags the parser writes in normal playback,
which is correct today — T-379 §1.4), and outcome (ii) narrows to
**L2 dead** (the arm never ran) or a **patch-mechanics defect that
fails silently** (e.g. a mis-encoded trampoline that returns to stock —
a build defect the validator's word-for-word diff must already have
excluded, §5). If the pre-flight cannot be done (no MakerNote in the
test photos), outcome (ii) stays fully ambiguous and the Tier-3 proposal
must say so. Either way, (ii) is a *report*, and the next step after
(ii) is the resolver above, not a conclusion.

### (iii) A fault on the lever press (hang/crash)

**Reading: L2 live and the patch faulty.** The arm ran and something in
the trampoline/cave/body (or the converter path it unlocked) faulted.
**Confinement:** by §2, the fault can only trigger when the L2 arm runs
— i.e. on a lever press in normal UI operation. It cannot trigger at
boot (link 2: boot never calls the dispatcher) and cannot trigger on
the version-up menu (links 3–7: that chain never delivers
`0xF0000015` to the dispatcher). **Recovery: the menu reflash** — the
revert 2.00.10 (§1), installed through the same update menu the fault
cannot touch. A power cycle alone does not remove the flashed patch
(it is persistent), but because the fault only triggers on the lever
press, a power cycle returns a *bootable, usable* camera (USB/PTP come
up long before any key dispatch, T-379 §2.5) from which the menu reflash
can be run; the power cycle is a usability step, not the fix. **H13 is
the never-expected backup** — it covers the first-stage *load*-failure
class (checkpoint 3 §3.3/S2), which an arm fault is not; it would only
become relevant if the *build* were wrong in a way that breaks APP load
(§4.3), not for a runtime arm fault.

### 3.3 The fourth observation (pre-declared, not one of the owner's three)

**The wrong sim shown** (not the photo's own, not Provia). This is the
stale-`pb` case (T-379 §6(b2)): the single global slot holds a previous
photo's values that still pass the family gate, so the patch draws the
previous photo's sim. It proves L2 live *and* the gate passed, but it is
**not success** — the two-photo back-to-back sequence (T-379 §9) exists
to catch exactly this. Pre-declared reading: **report as stale-passing;
do not count as (i), do not count as (ii).** If it occurs, the fix as
designed is incomplete (the gate needs a freshness condition the bytes
alone cannot supply — OQ-4) and the flashed image should be reverted via
the menu while the lead decides the next design. Out-of-scope photos
(family ∉ set, including unmatched bitfields) showing Provia are
**expected per the scope statement, not a failure** (T-379 §9(iii)).

---

## 4. Failure-mode analysis for the flashed fix (delta 4)

Per AGENTS.md ("a modification claim names its failure modes"): what it
changes, what it must preserve, what happens if it is wrong, and whether
a power cycle, H13, or neither recovers.

### 4.1 What the patch changes (APP bytes only)

Exactly the fix diff map of §1.2: the trampoline word
`[0x4041CD50,0x4041CD54)` (container `[0x09400A70,0x09400A74)`), the cave
body `[0x40E38274,0x40E38274+120)` (container `[0x09E1BF94,0x09E1C00C)`),
the three version sites (V1/V2/V3), and the `0x1FC` correction word.
At runtime, on the gated path only, it writes one stack byte
(`[sp+0x2EC]`, inside the `0x2F8` frame) — the `[buf+0x1A0]=0x29` marker
(T-379 §2.5). It writes only caller-saved registers (`{r0,r1,r2,ip}`);
`r3` (the relocated load's destination, live for the `strb @0x4041CD58`),
`r4–r8`, `sp` and `lr` are untouched (T-379 §3.3/§7, T-381 §5 PM1–PM6).

### 4.2 What it preserves

- **The stock fallback.** On any gate failure (pb null, wrong L1
  section, wrong family) no store occurs and the buffer is left exactly
  as stock — Provia, today's behaviour (T-379 §2.3). The patch's only
  job is to *permit* the already-correct converter to run on the photo's
  own struct (T-379 §0); every other behaviour is the firmware's own.
- **The first stage (UPD) and the NAND reserved-block header** —
  untouched (standing rule; the builder must prove P1/HDRs byte-identical,
  §1.2). The cave choice needs no size change, so no header field is
  implicated (T-379 §3.2/§5).
- **Every byte outside the six fix ranges** — including the T-388
  OFF→ON range (byte-identical `1F 01`, §1.1), all of P4/P5/P6, and the
  remaining 276 B of the cave (zero).
- **Boot and the update menu** — by the §2 exclusion, the patch code is
  unreachable from both.

### 4.3 What a WRONG patch does — two classes, kept apart

**Class R (runtime fault — the patch as built is wrong in its logic or
encodings).** Confined to the L2 arm by §2. The worst case is corruption
of the arm's own behaviour: the L2 key misbehaves or the camera hangs
**on the lever press only**. The camera still boots (link 2), USB/PTP are
unaffected (booted long before any key dispatch), and — critically —
**the update menu still works** (links 3–7), so **the menu reflash
(revert 2.00.10) always remains available**. A power cycle does not
revert the flash but restores a usable camera (the fault needs a lever
press to trigger); the menu reflash is the definitive recovery. H13 is
not needed for this class and is not claimed for it.

**Class B (build/verifier fault — the image as built breaks APP load).**
If the builder miscomputes the backdoor additive sum, the first-stage
load sum, or the container correction, the update is rejected at APP
load or the APP is rejected by the verifier: `"reboot" →
[0x1000003C]=1` / `"can't recovery" → assert`, **no APP init this boot**
(T-379 §6(d), T-396 §3), a boot loop in which **the update menu is
unreachable and neither a menu reflash nor a power cycle recovers** —
recovery is **H13** (first-stage load-failure class, checkpoint 3 §3.3).
This class is *not* confined to the L2 arm, which is why the
executed-verifier review on the exact built hashes (§5) is the gate
before any flash: a statically undecided accept/reject is a boot-loop
gamble (T-396 §3). The patch ranges disturb the verifier sums exactly as
any APP byte change does (T-379 §5: the site word and the cave words are
both in the summed image) — the builder must recompute every affected
sum over the built image and the independent validator must *execute*
the verifier over the built image (the T-396 class), not reason about
it. **This is the single most consequential failure mode of the whole
discriminator, and it is a build-time class, not a runtime one.**

**Disable-without-reflashing: this patch cannot be disabled without
reflashing.** It is a flashed APP change, not a card-gated behaviour
(T-379 §2.5, restated). The mitigations are the gate (stock fallback),
the boot/update separation (§2), and the menu reflash (§4.3 Class R).
Stated plainly per the method's preference rule. For the same reason a
wrong-site outcome (L2 ≠ lever — the identity campaign's residual) would
leave the patch inert-but-flashed; the discriminator *is* the test for
that, and the revert is its undo.

---

## 5. The execution plan (resting) (delta 5)

All of this is **after the first flash has succeeded**, per the owner's
stop. Nothing in this section is authorised by this document; it is the
resting plan the lead will execute once the stop lifts. No step below
builds, flashes, or touches a camera under this task.

1. **Build** (the T-396 machinery, `scripts/images/t396_build_both.py`
   class): verify stock container/UPD/APP hashes (fail-closed); re-prove
   the F117 stock round-trip byte-for-byte *before* emitting any modified
   image (fresh subprocess + in-memory); build fix and revert in memory
   twice (determinism) with *only* the §1.2 edits; recompute the `0x1FC`
   correction (two implementations); re-open each image and re-parse
   **both** version fields (FFSD nibble parse `(2,0,9)`/`(2,0,10)` and
   CurrVer immediates `#9`/`#10`, plus the ladder decision on the built
   bytes); assert protected regions byte-identical and every changed
   byte inside the declared ranges (including: OFF→ON range identical,
   cave stock all-zero fail-closed, cave bytes word-for-word the
   assembled patch, 276 B tail zero); write to git-ignored
   `build/images/` + a hashes-only manifest in the T-396 shape. The
   builder re-runs the §3.2 cave scans (zero-fill, outside indexed
   ranges, no literal/branch refs in the scanned classes) over the
   *built* image (T-379 §6(e)).
2. **Executed-verifier review** (the T-396 class, on the *new* hashes):
   an independent validator executes the APP verifier's own code over
   stock/fix/revert/mutant images (instruction-level harness, T-377/T-396
   class), requires stock == fix == revert on every image-driven leg,
   and requires the negative control (one byte flipped inside a summed
   region) to diverge. The ROM-leg bound is carried as the
   owner-accepted residual exactly as T-396 states it (unmodified first
   stage; updater-maintained header checksum; APP-bytes-only at stock
   size; identical-input daily boots) — it does not need re-litigating,
   and the §4.3 Class-B stake is stated alongside it. **The validator
   must first re-derive which sum block(s) cover APP file `0x41CD50`
   and `0xE38274`** (see §6 — the T-396 executed loop covers
   `[0x40020000,0x40040000)`, which the patch ranges do not intersect, so
   the patch's verifier coverage must be established, not assumed).
3. **Plan-critic critique** of the flash plan (the T-377 Rev-2 shape):
   the two exact hashes, the pre-declared outcomes (§3, including the
   (ii) ambiguity and the wrong-sim fourth observation), the PLAY /
   OlderVer gate discipline (offer shown ≠ will install, §1.3), the
   per-outcome recoveries (§4.3), the card attestation, and the
   never-power-off discipline.
4. **Tier-3 flash request** to the owner: the exact fix (2.00.09) and
   revert (2.00.10) hashes, the two-photo verification protocol shape
   with MakerNote pre-flight (§3.2 resolver), the go pinned to those
   hashes (AGENTS.md owner rule 2026-12-09/11), and the resting ladder
   (this go = exactly fix 9 then revert 10; re-copying fix 9 after the
   revert refuses by design).

---

## 6. What the eventual validation should attack first

**The verifier coverage of the patch ranges (§4.3 Class B).** The T-396
executed verifier proves equality on the image-driven leg whose loop
reads `[0x40020000,0x40040000)` (APP file `[0x20000,0x40000)`), and the
T-396 version/edit bytes all lie *outside* that range and outside the
fixed regions `[0x40E37C00,0x40E38274)` / `[0x1F0,0x200)` (T-396 §1f).
The fix's patch ranges — site APP file `0x41CD50`, cave APP file
`0xE38274` — also lie outside that loop range, but T-379 §5 asserts both
disturb the backdoor verifier (the sum is over image blocks derived from
the NAND header fields, not only over the executed loop's window). The
validator must re-derive, from the verifier's own bytes
(`0x40000338..0x400005C8`, the block geometry and the stored-sum
comparison), **which block(s) cover file `0x41CD50` and `0xE38274` and
where the stored sum that must be recomputed lives**, then show the
executed harness actually differentiates those bytes (a negative control
*inside the cave/site blocks*, not only inside `[0x40020000,0x40040000)`).
If the executed harness cannot differentiate the patch ranges, the
flash-readiness verdict for the fix is NOT READY until it can — this is
the one place in this delta where a *new* executed check is needed, and
it is a build-phase check, not a design defect. (The version ranges'
coverage is already proven by T-396; only the patch ranges are new.)

Second: the rev-10 encoding (`'A'`/`#10`, §1.1) — the validator should
re-derive the nibble parse on the built revert bytes and confirm
`(2,0,10)`, not `(2,0,16)` or a length change.

---

## 7. Grades proposed, handoff, reproduction

**Grades proposed (lead promotes):** version-space extension (fix 9 /
revert 10 diff maps + ladder) **CONFIRMED (design)**; update separation
**CONFIRMED-scoped** (OQ-3 closed to the boot grade; T-381's PROVISIONAL
superseded by §2 — lead to record); boot separation CONFIRMED-scoped
(restated); "this flash resolves the lever identity" **UNKNOWN until
run** (the discriminator is the test; outcomes pre-declared §3);
"the T-379 patch fixes the lever bug" remains **UNKNOWN** (conditional
on L2, as T-379/T-381 state — the flash is how it stops being
conditional). No canonical grade or Linear record is changed by this
task (lead owns both).

**Handoff:** this document
`research/patches/T-400-discriminator-deltas.md`; helper
`scripts/patches/t400_discriminator_deltas.py` (101/101, exit 0;
SHA-256 `64d097631ec231c3c4875e07ed697d33d12d123bcdb364c539601ed1d7829ffa`
at first run — re-hash at commit; the script is deterministic and
read-only). **No build was performed and none is authorised by this
document**; no artifact hash exists to hand off (that is the owner's
stop, not an omission). Strongest sections: §2 (the exclusion trace is
link-by-link byte-cited over the full named chain, with the indirect
blind spot counted rather than hidden) and §1.2 (the diff maps are exact
ranges/values the builder can assert mechanically). Weakest: §2.5's
indirect-call scope (honest, but it is a scope limit, not a proof) and
§4.3 Class B's verifier-coverage question (§6), which only the build-phase
executed review can close. **Single question the eventual validation
should attack first: which verifier sum block covers the patch ranges
and does the executed harness differentiate them (§6)?**

**Reproduction:**

```sh
.venv/bin/python3 scripts/patches/t400_discriminator_deltas.py   # 101 checks, 0 FAIL, exit 0
.venv/bin/python3 tests/t379-lever-fix-design.py                 # 109/109 (prior design, regression pin)
```

*Offline, design-only. The lead owns canonical grades and the Linear record.*

---

## Addendum (2026-12-13) — T-403: the scheme update (XHF-639 / XHF-612)

> **Status: DESIGN DELTA ONLY — NO BUILD.** This dated addendum is the
> only change made by T-403. It creates nothing under `build/`, changes no
> APP byte, performs no camera/USB/live work, and makes no Linear write
> (the lead records). It does **not** rewrite §§0–7 above; it supersedes
> only the points named in §A.6. **The owner's scheme change (2026-12-13,
> recorded on XHF-612 — the T-377 scheme record)** is: **the fix image
> carries the container `FFSD_BRN` = 2.00.07 with the APP `CurrVer` =
> 2.00.00; the revert is the genuine, byte-identical stock 2.00.06
> `FPUPDATE.DAT`; no version ladder — every future fix reuses 2.00.07.**
> Rationale (XHF-612): the gate compares the candidate's container version
> against the *running* APP's `CurrVer`; with the fix's `CurrVer` =
> (2,0,0), the genuine stock (2,0,6) installs over it — the true stock
> rollback — and the fix (2,0,7) installs over both the stock (2,0,6) and
> its own running (2,0,0).

### A.1 — The fix image's version ranges: V1 = `37`, V2/V3 = `00`

The validated L2-arm patch itself is **unchanged** (the trampoline, the
cave body, the gate, the single store — T-400 §§1–4 carry over). Only the
version values change, from the T-400 original's consistent 2.00.09
(V1 = `'9'`, V2/V3 = `#9`) to the scheme's split fields:

| Site | Container `[start,end)` | APP VA / file | Stock → New | Meaning |
|---|---|---|---|---|
| **V1** (container `FFSD_BRN` rev digit) | `[0x08FE46C0,0x08FE46C1)` | VA `0x400009A0` / file `0x9A0` | `'6'` (`0x36`) → `'7'` (`0x37`) — candidate byte **`37`** | the **candidate's** version, the one the gate parses: (2,0,7), string `v2.0x00.0x07` |
| **V2** (`CurrVer` struct immediate) | `[0x09469DB4,0x09469DB5)` (changed byte 0 of the word `[0x09469DB4,0x09469DB8)`) | VA `0x40486094` / file `0x486094` | `E3A02006` (`mov r2,#6`) → `E3A02000` (`mov r2,#0`) — candidate byte **`00`** | the fix APP's self-reported `CurrVer` = (2,0,0), **not** 07 |
| **V3** (`CurrVer` compare immediate) | `[0x09469F48,0x09469F49)` (changed byte 0 of the word `[0x09469F48,0x09469F4C)`) | VA `0x40486228` / file `0x486228` | `E3530006` (`cmp r3,#6`) → `E3530000` (`cmp r3,#0`) — candidate byte **`00`** | while the fix runs, the gate's `CurrVer` side **is** (2,0,0) |

**Fix diff-map shape (6 ranges, the T-396/T-402 manifest conventions —
`diff_map` / `correction_word` / `currver_readback` / `ffsd_readback` /
`version_sites` / `checksum_site_guard` / `protected_regions`):**

| # | Container `[start,end)` | Class (manifest `class`) | Stock → New |
|---|---|---|---|
| F0 | `[0x000001FC,0x00000200)` | correction word (P0 sanctioned exception) | stock word `0x03B263C0` → recomputed (32-bit additive sum over `[0, u32@0x10)` == 0, two implementations; builder computes, validator re-sums) |
| F1 | `[0x08FE46C0,0x08FE46C1)` | V1 FFSD rev digit | `0x36` → `0x37` |
| F2 | `[0x09469DB4,0x09469DB5)` | V2 CurrVer struct imm | `0x06` → `0x00` |
| F3 | `[0x09469F48,0x09469F49)` | V3 CurrVer compare imm | `0x06` → `0x00` |
| F4 | `[0x09400A70,0x09400A74)` | trampoline (1 word) | `E5943000` (`ldr r3,[r4]`) → `0xEA286D47` (`B` cave) |
| F5 | `[0x09E1BF94,0x09E1C00C)` | cave body (30 words, 120 B) | all-zero → 29 T-379 encodings + branch-back `0xEAD79299`; the remaining 276 B of the cave stay zero |

Read-back identities the eventual builder/validator assert (T-396 manifest
shape): `ffsd_readback` = (2,0,7) via both the string and the nibble parse
(`rev_digit_container_offset 0x08fe46c0`, `string_container_range
[0x08fe46b5,0x08fe46c1)`); `currver_readback` = (2,0,0) with
`struct_word 0xe3a02000 @ container 0x09469db4, VA 0x40486094` and
`compare_word 0xe3530000 @ container 0x09469f48, VA 0x40486228` —
**the two read-backs deliberately disagree (7 vs 0)**; that is the scheme,
not a defect (XHF-612: no consumer compares them). Every other byte is
byte-identical to stock: the T-388 OFF→ON range
`[0x09BC0A94,0x09BC0A96)` stays `1F 01`, P1 UPD / P2 HDR1 / P3 HDR2 /
P8 HDR3 / P10 trailer / P0 `[0,0x1FC)` are untouched, image size
unchanged. The rev-10 encoding of T-400 §1.1 (`'A'`/`#10`) is **retired**
with the ladder: no range in this scheme carries rev 10.

### A.2 — The revert redefined: the genuine stock file, no revert build

**There is no revert image to build.** The revert step of any future flash
plan is the **genuine, byte-identical stock** `FPUPDATE.DAT` — 165,795,434 B,
SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`
(path `firmware/original/2.00/FPUPDATE.DAT`, the T-396 pin) — hash-verified
on the card before use, exactly as the stock hand-check file is verified.
Stock carries its own valid correction word and its own `FFSD_BRN` 2.00.06;
no recomputation, no new hash, no manifest entry. **The previously designed
"revert 2.00.10" — and the T-400 original's 2.00.09/2.00.10 ladder
(§§1.1, 1.2 R0–R3, 1.3, 4.3, 5) — is RETIRED.** The T-396 bumped revert
2.00.08 is likewise retired (XHF-612).

### A.3 — The ladder logic replaced: a two-file cycle

Gate (unchanged): `SetupMenuVersionUpCheck` (`0x40485F08`) takes the
`OlderVer` branch iff `NewVer <= CurrVer`, where `NewVer` is parsed from
the **candidate container's** `FFSD_BRN` and `CurrVer` is the **running
APP's** V3 immediate (T-392/T-393). On the actual values of this scheme
(candidate fix (2,0,7) / candidate stock (2,0,6); running stock (2,0,6) /
running fix (2,0,0)):

| Running → Candidate | Verdict |
|---|---|
| stock (2,0,6) → fix (2,0,7) | **OK** (7 > 6) ✓ |
| stock (2,0,6) → stock (2,0,6) | OlderVer (refused — equal; the expected hand-check refusal, not an install path) |
| fix (2,0,0) → fix (2,0,7) | **OK** (7 > 0) ✓ — a reflash of the fix over itself |
| fix (2,0,0) → stock (2,0,6) | **OK** (6 > 0) ✓ — the true stock rollback |
| post-revert (stock 2,0,6) → fix (2,0,7) | **OK** ✓ — the cycle repeats with no version escalation |

So the fix installs over every state the camera can be in (stock, its own
running state, post-revert), the stock installs over the fix, and **every
future fix reuses container 2.00.07** — no escalating version numbers, no
re-copy refusal. (Version reuse does not waive the standing discipline:
each future fix still needs its own build, executed-verifier review, and a
go pinned to its hash.)

### A.4 — The outcome space unchanged, with the deliberate cost stated

The three outcomes of T-400 §3 stand verbatim — §2's boot/update-path
exclusion and §4's failure-mode classes are unaffected (the version bytes
are outside the L2 arm; the patch bytes are identical):

1. **(i)** the lever shows the photo's correct film sim ⇒ L2 live **and**
   the fix works;
2. **(ii)** the lever still shows Provia ⇒ **L2 dead OR the patch's gate
   never passed** (pre-declared ambiguous; the MakerNote pre-flight
   resolver of §3.2 still applies);
3. **(iii)** a fault on the lever press ⇒ L2 live and the patch faulty,
   confined to the lever press, recovered by the menu reflash — **now the
   genuine stock revert (§A.2)**, installed over the running (2,0,0) per
   §A.3. The wrong-sim fourth observation (§3.3) is likewise unchanged.

**One effect note added (XHF-612, Requirement 2 — the owner's accepted
effects).** While the fix runs, its `CurrVer` = (2,0,0) means the
**anti-downgrade protection is disabled for anything ≥ (2,0,1)**: any
candidate newer than (2,0,0) installs, not only the two files of the
cycle. This is the scheme's deliberate cost; it is **restored on the stock
revert** (`CurrVer` back to (2,0,6)). Carried alongside: the update screen
still shows major.minor only (`2.00`, unchanged in appearance); the offer
line reads the candidate (offering stock: `2.0006`; offering the fix:
`2.0007`); the EXIF/BT/boot-log `COLDDATA` copies stay at their untouched
(2,0,6) constants (T-395 census: report-only, none compared with the
gate); and the numeric compare is lexicographic on (major, minor, rev),
so a hypothetical 1.x-line candidate (major 1 < 2) would still refuse even
while modded — no realistic case affected (XHF-612).

### A.5 — The standing no-build stop is unchanged

**Nothing builds until the first flash (the T-402 mod) has succeeded.**
This addendum authorises no build: no artifact hash exists for the
discriminator fix under this scheme, and none is claimed. When the stop
lifts, the eventual build is the *single* fix image of §A.1 (one image,
not a fix/revert pair), followed by the executed-verifier review on its
hash, the plan-critic critique, and the Tier-3 request naming that hash
and the genuine stock SHA of §A.2.

### A.6 — What this addendum supersedes (and what it does not)

*Superseded/retired:* the 2.00.09/2.00.10 version values (§§0, 1.1–1.3,
7); the revert manifest (R0–R3, §1.2); the one-way ladder and the
"re-copying refuses" rule (§§1.3, 5); every "revert 2.00.10" recovery
reference (§§3(iii), 4.3, 5); the rev-10 encoding check (§6, second item —
replaced by the (2,0,7) vs (2,0,0) dual read-back of §A.1).
*Unchanged:* the L2-arm patch and its confinement (§§2, 4.1–4.2), the
outcome readings (§3), Class B (build/verifier fault, §4.3), the
verifier-coverage question (§6, first item), and §5's ordering
(build → executed-verifier review → critique → Tier-3) with the single
image of §A.5 in place of the pair.

*Offline, design-only. The lead owns canonical grades and the Linear
record. Task T-403 (Linear XHF-639); scheme record XHF-612 (2026-12-13).*
