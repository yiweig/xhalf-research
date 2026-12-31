# T-472 — C1 lever fix re-sited into the verified `.text` cave (XHF-721)

> **Verdict: PASS (offline, Tier 0–1 only).** The T-455 C1 blob re-assembled at
> `0x4093DB1C`, emulation-proven **after** simulating the accept-tail `.bss`
> zeroing: the boot-1 state falls through cleanly to stock, the active
> lever-review behaviour is unchanged from T-455, all mutants bite, and the
> (new) flags-dependency gate is answered **no-preserve-needed** by decode.
> **Nothing was built into an update image, sent, or flashed** (owner HOLD);
> no container, no signing. This report + script + `build/payloads/t472-*`
> are the only outputs. Linear was read-only (XHF-721 read; no writes).

**Task:** T-472 (Linear XHF-721, team XHF), patch-engineer, 2026-12-30.
**Reproduce:** `.venv/bin/python3 scripts/patches/t472_c1_resite.py` → exit 0,
**130 PASS, 0 FAIL** (two consecutive deterministic runs, identical artifact
hashes). Exit is non-zero on any pin mismatch or failed gate; artifacts are
written only on full PASS.

| Artifact | Size | SHA-256 |
|---|---:|---|
| `scripts/patches/t472_c1_resite.py` | — | `4d91dbbe3c3328bac8dbf48d6cae7005f41eb748aaaaf95a60d97f85ad19fa8c` |
| `build/payloads/t472-c1-blob-212.bin` (git-ignored) | 212 B (53 words) | `fd06dacfd7959ae290cb2c4ef92d2acb591fabb4bca9897201eb8e8e0ab8cce2` |
| `build/payloads/t472-c1-resite-216.bin` (site word ‖ blob, git-ignored) | 216 B | `838fbb16024c5ac03e30b0d1bad15fe497c8c4a6c4654744b3d3e1cac5f7f421` |
| `build/payloads/t472-manifest.json` (git-ignored) | — | `c4abc4caf07ab33e276c23f95ca1415b43c49473e7415c34661fdb07f3a4ed8c` |
| Input slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (fail-closed in-script) |

All ranges `[start, end)`, end-exclusive. VA = `0x40000000` + slice offset.

---

## 1. The change (exactly what bytes change)

In the 2.00 APP slice above, a future image builder would apply:

| Range | Stock | Patched |
|---|---|---|
| `[0x4020F76C, 0x4020F770)` (site word) | `0xEAFFE716` (`b 0x402093CC`) | `0xEA1CB8EA` (`b 0x4093DB1C`) |
| `[0x4093DB1C, 0x4093DBF0)` (cave blob, 53 words) | 212 × `0x00` | blob below (SHA `fd06dacf…`) |

Total changed span: **216 B** (4 + 212). Nothing else changes. The blob logic
is T-455's unchanged (gate → one `BL PB_DrawFilmSimuFilter (0x405621D4)` with
marker `[sp+0x1A0]=0x29`, `[sp+0xC0]=0`, `r0=1, r1=sp`; stock fallback
`pop {r0,r1,r2,lr}; b 0x402093CC`), re-assembled with clang
`-target armv7-unknown-unknown` and the two PC-relative words fixed up for
`CAVE_VA = 0x4093DB1C`: word 47 `BL → 0x405621D4` (`0xEBF0917D`), word 52
`B → 0x402093CC` (`0xEAE32DF6`); both targets recomputed mechanically from the
encoded words, and capstone (second decoder) agrees word-for-word at the new
base (all 53 words decode; mnemonic sequence asserted).

**One deliberate delta from T-455 (word count unchanged, 53):** the four
compares that used `ip` as scratch now use `r2` (words 5, 6, 19, 20, 23, 24,
30, 31, 33, 34, 36, 37 — register-field change only; plus words 47/52 above,
14 words differ from the T-455 blob in total). Reason: the task's boot
acceptance requires the fallback to arrive at `0x402093CC` with **`ip`
bit-identical** to stock; T-455's `ip` compares clobbered it. `r2` is dead at
each use (saved by the entry push; offset dead after word 4; `pb` stays in
`r0` through the section compare at word 19–20) and is restored by the pop, so
the handover is bit-identical including `ip` at unchanged 440 B frame. The
capstone write-set is therefore `{r0, r1, r2}` (+ balanced `sp`, `lr`
saved/restored) — a strict subset of T-455's `{r0, r1, r2, ip}`; `r3` and
`r4–r11` are never written by the cave (proven statically and by the tracked
emulator write-set, §5).

## 2. Facts re-derived from the bytes (not taken from T-455/T-471)

All asserted in-script against the pinned slice; failures exit non-zero.

- **Site/dispatcher:** site word `0xEAFFE716` → `0x402093CC`; immediately
  before it `pop {r3,r4,r5,lr}` (`0xE8BD4038` @`0x4020F768`) — frame already
  popped, so at the site `lr` is the caller's return and `r0/r1/r2` are the
  stock tail-call arguments. Dispatcher prologue `push {r3,r4,r5,lr}`; clamp
  `cmp r2,#9` / `movhi` at `0x4020F754/758`.
- **Gate operands:** screen VA `0x40E65950+0x1008 = 0x40E66958`; screen-arm
  `movw #0x2050` @`0x4046E320` + `cmp` @`0x4046E324`; live-view
  `movw #0x2010` @`0x404D88C4`. Converter pool word @`0x405621C8` =
  `0x40E0F514`, slot load `ldr r2,[r3,#8]` @`0x40561F74`, family
  `ldrh [r2,#6]` @`0x40561F8C`, marker `ldrb [r0,#0x1A0]`/`cmp #0x29`/`bxne`
  at the converter entry, exit `strb r3,[r0,#0x1A0]` (converter overwrites
  the scratch marker byte with the index — the PB ceiling at
  `cmp r1,#0x28` @`0x40562230` + `pophi` therefore tests the index, or the
  leftover marker on the `bxne` path). `PB_Draw` mode check
  `ldrb [r3,#0x886]` @`0x405621E8`; main tail `b @0x405622A4 → 0x40508FB0`;
  FSIM tail `b @0x4056226C → 0x402294D4`; leaf-table pool `0x40BD5984`
  (leaf-select classes re-derived by reading its bytes: idx `0x00–0x0C` →
  `0x402294D4`, idx `0x0D+` → `0x402298E0`).
- **Dispatcher reachers (direct `BL` census):** exactly 4 —
  `0x4041CDCC, 0x404BE70C, 0x404BE85C, 0x404BE9E0` (boot lr `0x404BE9E4` is
  the last). Stack word `mov r2,#0xf00` @`0x4004114C`.
- **Cave:** `[0x4093DB1C, 0x4093E000)` is 1252 B all-zero (SHA-256
  `c8480951…f19b0`); preceding function `FUN_4093dad4` ends
  `pop @0x4093DB10` / `bx lr @0x4093DB14`, last pool word @`0x4093DB18` =
  `0x40E37BEC` (its `ldr` @`0x4093DADC` resolves to exactly that pool slot —
  pool end == cave base); index record end_va `0x4093DB18`; data table starts
  @`0x4093E000` (`0x8101B107`). Whole-slice scans: **0** branch targets and
  **0** LDR-literal destinations inside the 212 B blob range; **0** raw words
  (any byte offset, incl. `|1`) equal the cave base; the full run's only
  branch hit is T-471's noise (`0x40BF48C0 → 0x4093DF0C`, outside the blob,
  site outside every indexed range). Cave is inside `.text`
  `[0x40001820, 0x40D5EFD0)` and outside `.bss`; blob leaves `0x410` B zero
  margin to the table.
- **Accept tail / `.bss` bounds:** decoded `0x40000684..0x400006C0`
  (`ldr r2,[pc,#0x10c]` → pool `0x40000798 = 0x40000B00`; `w7=[r2,#0x1C]=
  0x00E37C00`; `w11=[r2,#0x2C]=0x00E68858` align64 → `0x00E68880`; zero loop).
  Bounds used by the simulation are derived from those two table words in-run.

## 3. Flags-dependency gate — verdict: NO preservation needed

The stock site is unconditional, so entry flags at `0x402093CC` are whatever
the dispatcher's predecessor left; the cave's `cmp`/`bne` chain changes them.
Decode of the stock target's first block (`0x402093CC..0x40209404`, 15 words)
shows:

```
0x402093CC push {r4,r5,r6,r7,lr}   ; unconditional, sets no flags
0x402093D0 cmp r1,#2               ; FIRST flag-setting instruction
0x402093D4 sub sp,sp,#0x14         ; no flags
0x402093D8 mov r5,r1               ; no flags
0x402093DC mov r7,r2               ; no flags
0x402093E0 beq …                   ; first consumer — of the cmp above
```

No instruction consumes flags before `cmp r1,#2` sets them. Proven three ways
in the harness: (a) static decode (above); (b) exhaustive emulation —
the first block executed under all 16 entry NZCV combinations ×
`r1 ∈ {0,1,2,3,4,0x10,0x11}` (112 runs) gives identical stop PC
(`0x40209400` vs `0x40209404`), `r5/r7/sp` for every combination;
(c) the four direct dispatcher callers: at each post-`BL` return address a
flag-setting instruction precedes the first flag-consuming conditional
(`0x4041CDD0`: setter@10<consumer@11; `0x404BE710`: 5<6; `0x404BE860`: 1<2;
boot `0x404BE9E4`: 1<2), so the pass path's `bx lr` flags (PB_Draw exit flags)
are dead at the caller, consistent with AAPCS (flags volatile across calls).

**Verdict: the cave does not save/restore CPSR on any exit path.** Fallback
arrival flags may differ from stock; they are provably dead. Supporting
`ip` fact: no `ip`/`r12` operand appears in the stock block before its first
`BL` — and the re-sited cave never writes `ip` at all (§1), so `ip` liveness
is moot on the fallback; on the pass path `ip` is caller-saved for PB_Draw.

## 4. Register / stack / ABI proof

- Capstone write-set of the cave: `{r0, r1, r2}` (+ `sp` balanced,
  `lr` push@0 / pop@49 / pop@51); `ip`, `r3`, `r4–r11` never written.
  Exactly one `BL` (word 47). Push/pop lists exactly `{r0, r1, r2, lr}`.
- Emulator tracked write-set on the boot fallback: exactly `{r0,r1,r2,sp,lr}`
  (`{0,1,2,13,14}`); `r3=0x40E65930` (live at boot) untouched.
- Stack: frame = 16 (push) + `0x1A8` = **440 B**, 8-aligned, sub/add balanced.
  Re-checked against T-454 §8: `ViewRealTimeThread` stack `0xF00` = 3840 B;
  chain 48 + 32 + 440 = 520 B before PB_Draw (+24 PB frame +56 leaf = 600 B
  logged path); even with a `0x500` callee allowance 520+1280 = 1800 B < 3840 B.
  At the `BL`, `sp = entry_sp − 440` (asserted in every active case).
- `lr` discipline: entry `lr` saved by the push, restored by the pop on both
  exits (pass: `pop; bx lr`; fallback: `pop; b stock`). Both mutants bite (§6).

## 5. Post-zeroing emulation (memory model, boot, active, refusals)

**Memory model (mandatory order):** stock slice copy → patch applied →
simulate `0x40000684..0x400006C0` zeroing `[0x40E37C00, 0x40E68880)` (bounds
derived in §2; file-backed part `[0x40E37C00,0x40E38400)` zeroed in the image,
beyond-slice part is zero in the RAM overlay) → assert blob bytes at
`[0x4093DB1C,0x4093DBF0)` intact, site word correct, and old cave
`[0x40E38274,0x40E38348)` all zero. Runtime inputs (screen halfword, PB slot,
cfg block with mode byte, PB block, stack) are then written through a sparse
overlay as labelled test inputs. Execution is the harness's own A32-subset
interpreter over capstone-decoded instructions; `PB_DrawFilmSimuFilter` is
modelled from its bytes (mode check → converter **interpreted instruction by
instruction** from `0x40561F64` on emulated memory, incl. its
`strb [r0,#0x1A0]` index write → `#0x28` ceiling → leaf-table branch class),
with `r0–r3/ip` clobbered on return (AAPCS caller-saved) so the cave's
restores are genuinely tested. The FSIM leaf drawer itself is not interpreted
(§8).

**Boot state** (`research/captures/2026-12-30-uart-boot1-3word-bss-crash.log`:
`r0=5 r1=14 r2=0 r3=0x40E65930 ip=0xa0000e lr=0x404BE9E4 sp=0x41854068`,
`r4=1 r5=1 r6=0 r7=0x40D65418 r8=0xBF1CA335 r9=0 r10=0x418531C0 r11=0`,
CPSR `0x8000001F`). *Assumption (stated):* these crash-point registers are the
site handover state — in Sitting 2 the slide through `0x00000000`
(`andeq r0,r0,r0`, cond EQ with Z=0 in the boot CPSR, hence not executed; even
if executed `r0 &= r0` is the identity) writes no register, so `r0–r3, ip, lr,
sp, r4–r11` at the zeroed cave equal the site values. Screen modelled two ways
as "any value ≠ 0x2050": `0x2010` (named live-view ID, PROVISIONAL per T-455)
and `0x0000`. Both runs: first gate check fails (`bne fallback`), no `BL`,
arrival at `0x402093CC` with `r0–r3, ip, lr, sp` **and** `r4–r11`
bit-identical to entry. On "written no memory": the write log contains
exactly the four 4-byte push-frame stores at `[sp−16, sp)` holding the saved
`{r0,r1,r2,lr}` (then popped; `sp` identical) and **no other write anywhere**
— no gate, PB, screen, or code writes. The 16 B frame sits in the caller's
free stack below `sp`; its bytes-after-pop are asserted and logged, not
hidden. The stock block after `0x402093CC` decodes sanely (15 words, §3) and
executes identically under the invariance runs.

**Active lever-review inputs** (screen `0x2050`, mode byte `5`, entry regs =
boot state): owner photo `fam 0x8000 / bf 0x0800` → one `BL`, args
`r0=1, r1=entry_sp−440`, `[sp+0xC0]=0`, `[sp+0x1A0]=0x29` at call, converter
index **5 (CNEG)** via interpreted converter, leaf → `0x402294D4`, stocked
counterpart (unset live selector, clamp model) = PRO index 0 — the bug→fix
pair. All canonical families pass identically: `0x8000` bitfields
`0x120→2, 0x200→1, 0x600→3, 0x700→7, 0x800→5, 0xA00→6, 0xB00→4`; `0x310→12`;
`0x500→8, 0x501→10, 0x502→9, 0x503→11` (each: FSIM leaf, converter write-set
⊆ `{r1,r2,r3}`, exit `r0/r1/r2/lr/sp` and `r4–r11` identical to entry;
`r3/ip` at pass exit are PB_Draw's (caller-saved, modelled clobbered) —
the cave itself never writes them). Advanced case (`p48=1, p4c=0x100000`)
→ index `0x0D`, leaf class `0x402298E0` (T-455's band-only divergence, now
byte-classified from the leaf table).

**Refusals** (all land on stock with identical `r0–r3/ip/lr/sp`, no `BL`,
push-frame-only writes): screen `0x2010` / `0x2051` / `0x0000`; `pb=0`;
wild section `pb=0x41001000` (asserted: `[pb+6]` never read — section check
precedes the family deref); wrong family `0x1234`; mode byte `0` and `6`.

## 6. Mutant ledger (every mutant bites)

| Mutant | Mechanism | Result |
|---|---|---|
| screen base `0x40E65950→…954` (word 1 imm) | pass case falls back to stock | bites |
| screen offset `0x1008→0x100A` (word 3 imm) | falls back | bites |
| PB base `0x40E0F514→…518` (word 8 imm) | decoy cfg mode≠5 → falls back | bites |
| slot offset `+8→+0xC` (word 14 imm) | `pb=0` → falls back | bites |
| mode offset `0x886→0x887` (word 11 imm) | falls back | bites |
| family `0x8000→0x8001` (word 23 imm) | owner photo falls back | bites |
| comparator `#5→#6` (word 12 imm) | valid mode-5 capture falls back | bites |
| marker `0x29→0x2A` (word 43 imm) | PB `NODRAW_POPHI(>0x28)` instead of ICON 5 | bites |
| `lr` no-save (push/pop w/o lr) | exit `lr` = BL return `0x4093DBDC`, loops (CAP) | bites |
| `lr` clobber-unrestored (pop w/o lr) | `lr` wrong + `sp` off by 4, loops (CAP) | bites |
| X127 site `b 0x40E38274` after zeroing | word at old cave = `0x00000000`; zero-slide past old blob end, blob never executes | bites |

Address/base mutants change the compared **address/base/offset**, not only
the branch (AGENTS.md gate), and each starts from a passing case.

## 7. Integrity checks disturbed (stated, not built — HOLD)

Per the task, ranges are **cited from T-469 §3** (builder report
`research/images/T-469-6stage-bss-gate-builder.md`), not recomputed here —
with one re-derived correction the validator should note:

- **Correction to the task premise:** the site word does **not** lie in entry
  range 1. Entry range 1 is `[0x20000, 0xB9800)` (T-469 §3.3); the site slice
  offset is `0x20F76C`, which is in **no** entry range. It lies in thrMboot
  **stage-28's A band** `[0x1ED200, 0x3FFE00)` (sector words `0xF69/0x1FFF`
  read from table rows 2/3 in-run; band decode per T-469 §3.2). The cave
  (`0x93DB1C`) lies in **entry range 3** `[0x93DA00, 0x98B200)` only.
  Consequence: a built image must recompute the **stage-9 entry word
  `[0x40000B94]`** (driven by the cave via range 3) and the **stage-28 word
  `[0x40000BA0]`** (driven by the site via its A band) — the same two words
  the task named, with the attribution corrected. By T-469 §3.4's tiling
  (entry ranges + stage bands are disjoint), stages **11/23/29/32 are
  unaffected**. The six expected words are present at
  `[0x40000B94..0x40000BA8]` = `[0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677,
  0xB757]` (asserted).
- **Container sum `0x1FC`** and the device-side **`checksum2` (+0x44)** must
  be recomputed by the future builder (both changes are at offsets
  ≥ `0x40000`, i.e. in checksum2's domain; checksum1's domain is untouched).
  No image was built here; the T-469 builder owns these recomputes, and its
  `.bss` ban rejects the old placement outright.

## 8. What was NOT emulated or tested

- **On-camera behaviour** — nothing ran on hardware; HOLD stands. Boot-clean
  and lever-review behaviour are emulation results over the stated memory
  model, not live observations.
- **Layer visibility R1** (T-455 §3, carried unchanged): whether leaving the
  `0x10–0x13` layer buffers untouched ghosts depends on compositor opacity
  not in the held bytes. Closes only live on a patched draw.
- **The calling thread's real stack depth** — only T-454's static frame
  accounting (re-checked in §4) and emulation at the boot `sp`; interrupt/tick
  nesting and the true runtime depth are unmeasured.
- **Interrupts/timing** — the interpreter is sequential; IRQ entry during the
  cave (which preserves flags only insofar as §3 proves them dead, and writes
  no `r4–r11`) is not modelled.
- **PB block runtime contents** — gate/converter inputs are modelled
  patterns (owner photo fields byte-pinned from T-451/T-455); the real parsed
  block at review time, and `pb` freshness (the T-455 §2.4 two-photo
  falsifier), remain live-only questions.
- **PB_Draw/leaf execution beyond classification** — the logger call is a
  no-op, the converter is interpreted, the leaf-select branch is classified
  from table bytes; the leaf drawer `0x402294D4` studio drawing itself is
  not interpreted.
- **The cave's residual** — T-471's recommendation is PROVISIONAL-static with
  one computed-base residual; this task re-derived the blob-range censuses
  (§2) but cannot close a hypothetical computed-pointer reader statically.
- **CodeSentry interaction** with a flashed `.text` cave, signing, and any
  image build — not done (T-469 §9 carries the CodeSentry note).
- **Indirect dispatcher reachers** — the caller census is direct-`BL` only
  (index scope); the flags conclusion for indirect callers rests on AAPCS
  volatility, stated as such.

## 9. Failure modes and recoverability

What the patch changes: the source of every gate-passing screen-`0x2050` FSIM
preview draw — photo-recorded sim via the stock converter instead of the live
selector (T-455 §2 shared-screen scope unchanged by the re-site). What it
preserves: every non-`0x2050` draw (boot preview included, §5), the first
stage (UPD bytes), the NAND reserved-block header, image size, `r4–r11`,
`r3`/`ip` on all fallback paths, and entry flags where they are consumed
(proven dead where changed, §3). **Disable without reflashing: no** (flashed
APP change; the gate fallback is the only mitigation).

| # | Failure | Consequence | Recovery |
|---|---|---|---|
| (a) | Re-site/build wrong (site or cave bytes corrupted) | **The site is reached at the first preview OSD draw** (boot 1 proved reachability before any lever/file action; USB/PTP comes up later in boot — a crash here likely precedes a usable PTP update path). UI-thread fault/hang as in Failure X127 class. | **UART `SPBoot>` rescue (live-proven 2026-12-30)** — first stage and NAND header stay stock in this patch, so the rescue path that recovered Sitting 2 applies. Stock revert via update menu only if the menu is reachable in that failure mode. **H13 does not cover** an APP that loads then crashes (checkpoint 3 S2) — do not rely on it; a power cycle reboots into the same patched APP. |
| (b) | R1 resolves against C1 (layer visibility) | Ghost/stale band pixels on `0x2050` draws; cosmetic; boot/USB unaffected (carried from T-455 §6a). | Stock revert (update menu, if reachable; else UART rescue). Power cycle does not fix a flashed patch. |
| (c) | Gate/stale-`pb` semantics wrong on a shared reacher | Wrong photo's sim shown on post-capture/transition draws; cosmetic, same scope as T-455 §6b. | Stock revert / UART rescue as above. |
| (d) | Flags analysis wrong (a consumer before a setter exists on some unenumerated path) | Stock tail could take a wrong first-block branch for some `r1`. Bounded by §3's decode + 112-run invariance + caller scan; indirect-reacher residue is AAPCS-argued (§8). | Stock revert / UART rescue. |
| (e) | Verifier words miscomputed by a future builder (stage 9/28, `0x1FC`, checksum2) | Update rejected or APP load failure at handoff. | Rebuild with recomputed words (T-469 builder). If ever flashed in that state: load-failure class — UART rescue; H13 card path only for first-stage load failure, not relied on. |
| (f) | Cave residual (computed-base reader of the padding, T-471 §12) | Blob bytes overwritten/read as data at runtime; behaviour degrades to gate-dependent fallback or fault. | Stock revert / UART rescue as (a). |

## 10. Handoff — what the validator (T-473) should attack hardest

1. **The entry-range correction (§7):** independently confirm site offset
   `0x20F76C` ∉ entry range 1 and ∈ stage-28 A band, cave ∈ entry range 3
   only — i.e. that `[0x40000B94]` + `[0x40000BA0]` (+`0x1FC`+checksum2) are
   exactly the disturbed checks. This contradicts the task prompt's premise;
   treat the prompt as the suspect document.
2. **The flag gate (§3):** re-decode `0x402093CC`'s first block and the four
   callers' post-return instructions with fresh eyes; look for any
   conditional execution before `cmp r1,#2` on any path (including entries
   to `0x402093CC` that bypass the site — flags there are likewise dead by
   the same decode, but confirm).
3. **The `ip→r2` delta (§1):** verify `r2` deadness at words 5/19/23/30 from
   the emitted trace, and that no other word changed vs the T-455 blob
   (14-word diff recomputed independently).
4. **Boot-state assumption (§5):** the crash-regs = site-handover claim rests
   on the zero-slide writing nothing; attack the `andeq` semantics/cond-fail
   reasoning and the screen-value modelling (`0x2010` is PROVISIONAL-named;
   the `≠0x2050` property is what's actually used).
5. **Interpreter fidelity:** spot-check the converter interpretation against
   a second decoder path (e.g. hand-trace the owner photo), the PB model's
   mode/ceiling ordering vs `0x405621D4` bytes, and the write-log accounting
   honesty (push-frame writes are logged, not suppressed).
6. **Cave census scope (§2):** blob-range scans are re-derived here; the
   T-471 computed-base residual (§8) is explicitly not closed by this task.

**Single best next step:** T-473 validation of the above; only then does the
owner's later decision on building an image (Tier 1, via the T-469 builder
with this 216 B change spec) arise. HOLD stands until then.

*Offline only. No image built, nothing sent or flashed. The lead owns
canonical grades and the Linear record.*
