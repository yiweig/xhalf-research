# T-471 — the `.text` code-cave hunt (XHF-720)

**Task:** T-471 (Linear XHF-720, team XHF), disassembly-analyst, 2026-12-30.
**Scope:** offline, static, read-only per the owner's HOLD. Nothing touched a
camera; `firmware/original/` and `firmware/extracted/` were opened read-only;
nothing was executed, built, or flashed. Linear was read-only (task issue read;
no writes).

**Verdict: PASS — one primary cave of 1252 B (≥256 B) and one alternate of
1124 B, both strictly inside the owner's `.text` constraint
`[0x40001820, 0x40D5EFD0)`, both with a complete negative-evidence ledger.**
The cave *recommendation* is **PROVISIONAL** (static census + container
analysis; one stated computed-base residual, §12 item 1; not independently
validated and not observed on-device). The census *facts* below are directly
byte-grounded and reproducible with the task script.

**Primary: `[0x4093DB1C, 0x4093E000)`**,
slice offsets `[0x93DB1C, 0x93E000)`, 1252 B, all zero (313 words).
Stock-bytes SHA-256 (full run):
`c8480951197fbce4ebab9923b03fecb68cd29cc03a8aec33566ca90b604f19b0`.
The 212 B C1 blob fits at the run base: `[0x4093DB1C, 0x4093DBF0)`, stock
SHA-256 `f59194106e93b4b8bfc8b4347ce1f7992e383eef8e1526fce5ee65ba3ed35096`
(212 zero bytes), leaving 1040 B of margin. All ranges in this report are
end-exclusive and were recomputed mechanically.

**Dated correction (lead, 2026-12-30, applied):** the task text gave the
stage-11 hole's byte end as `0xADA280`; that is the **raw literal** at
`[0x4000F37C]`. The `sdiv` at `0x4000F0B4` truncates it to sector `0x56D1`,
and `0x56D1 × 0x200 = 0xADA200`. The hole is **`[0x98B200, 0xADA200)`**
(§8). The script's derived value was already `0xADA200` (floor-divide then
multiply); the report prose and one selftest pin carried the prompt's raw
literal and are corrected here. No candidate verdict changes.

---

## 1. Inputs and provenance (hash-verified, fail-closed)

| Artifact | Path | Size | SHA-256 |
|---|---|---|---|
| 2.00 APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Function index | `research/tooling/firmware-2.00-app-index.json` | 16,233,947 B | `4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9` (matches `scripts/analysis/INDEX.md`) |

- Address convention: `VA = 0x40000000 + slice offset` — **PROVISIONAL
  (strong)**, inherited from the shared tooling; nothing here upgrades it.
  The owner's task states the APP is loaded 1:1 and identity-mapped Normal
  write-back executable; that is the working premise, not re-proven here.
- `.text` constraint (owner): `[0x40001820, 0x40D5EFD0)`. This is also
  **CodeSentry region 0** (Finding F119; live registers base `0x1820`, size
  `0xD5D7B0`, runbook S80) — see §9 for the delivery consequence.
- Tools: `.venv/bin/python3` 3.12.12, capstone 5.0.7 (A32 LE and Thumb
  spot-decodes only), shared `scripts/analysis/xhalf.py` (slice verification,
  `branch_target`, `_ldr_literal_fields`, `FunctionIndex`). No unicorn; no
  pip installs. REA MCP was available but not used: the deliverable required
  a deterministic re-runnable census, and the one open residual (§10) is a
  *computed-base* reader, which no xref tool (REA included) can see — the
  full-slice lexical census already covers every static reference class an
  xref tool would report.
- Context re-derived, not cited as proof: T-468 (stage ranges), the
  2026-12-30 UART rescue report §3 (accept tail / `.bss`), T-455 (the 212 B
  blob), T-466 (entry-verifier structure). Every boot/stage constant used
  below was re-read from the slice and is asserted in the script.

## 2. Method

Script: `scripts/disassembly/t471_text_cave_scan.py`
(SHA-256 `a5365e88e9e7cfccfedf9da199fb84b4699337caed74e40be2df63ed2a0f3a82`).

1. **Inventory.** Every maximal run of ≥16 consecutive aligned words (≥64 B)
   inside `.text` of either (a) *padmix* — every word ∈ {`0x00000000`,
   `0xE1A00000` (ARM NOP), `0xE320F000` (NOP hint)} — or (b) *const* — any
   single repeated word value. Each run's fill histogram is recorded.
2. **Reference census (whole slice, every candidate).** At all 3,727,616
   aligned word positions, decoded as A32 LE:
   - `B`/`BL`/`BLX(imm)` targets (510,336 branch-shaped words; mask census,
     includes data words);
   - `LDR Rd,[pc,#imm]` literal pool slots (184,945 sites, both U directions);
   - `LDRD`/`STRD` literal pool slots (20 sites; bits 7:4 = `1101` class —
     `1011` is LDRH/STRH, `1111` is LDRSB/LDRSH, both excluded);
   - `ADR`/`ADD Rd,pc,#imm`/`SUB Rd,pc,#imm` resolved values (1,664 sites);
   - `MOVW`/`MOVT` adjacent pairs, both orders (42,155 MOVW / 8,011 MOVT),
     plus a weak *near-pair* class (complementary half within 4 words, same
     Rd, **no clobber check**);
   - raw 32-bit LE words equal to **any byte address** inside a candidate or
     to such an address `|1` (Thumb bit), at **every** byte offset
     (14,910,461 positions: 3,727,616 aligned + 11,182,845 unaligned);
   - function-index callees (direct `BL`/`BLX(imm)` edges) landing inside.
3. **Index coverage.** Overlapping records; nearest preceding record (max
   range end ≤ start) and its **literal-pool end** (max pool slot + 4 over
   LDR-literal sites inside its ranges); nearest following record.
4. **Container / noise ledger (§6).** The lexical census alone is **not
   sufficient**: a run can be read as data through its container's base
   (WAV chunk, descriptor table, zero entries of a live record table) with
   *no pointer into the run*. Every disqualification and every noise
   classification is pinned to asserted bytes in the script.
5. **Boot lifetime (§7), stage coverage (§8), reach (§5).** Re-derived from
   instruction words and pool values, with a stage-11 checksum spot
   reproduction and address/base mutants (`--selftest`, 23 checks).

**Thumb blind spot (stated up front):** classes 1–5 decode A32 only. A
Thumb-mode reader or branch is invisible to them; the `|1` raw-pointer scan
partially covers Thumb function pointers. Spot Thumb decodes of the
candidate neighbourhoods produced only ASCII-text garbage (rodata), not
coherent Thumb code; no Thumb code was identified near either survivor.

## 3. Candidate inventory (summary)

- **1384** runs ≥64 B inside `.text`; **78** ≥256 B; **1207** census-clean
  (0 hits of any class); after the container/noise ledger: **2 final-clean,
  both ≥256 B** (the primary and the alternate). Everything else is
  disqualified, a data table, or <212 B.
- All *padmix* runs that survived are **pure zero** fills (no `0xE1A00000`
  appears in any ≥64 B run; NOP padding between functions is <64 B).
- The *const* runs (e.g. `0x0D0D0D0D` 21,012 B at `[0x40B7F7FC,0x40B84A10)`,
  `0x25252525`, `0x0C0C0C0C`, the `0x…4000` gamma-ramp family at
  `0x40A3C920..0x40A443D8`, `0x00640064`, `0x80808080`, `0x000000FF`) are
  **structured data tables**, several with census hits and all presumed
  read via base+index even when 0 direct refs exist. They are classified
  `DATA-TABLE` and are **not** cave candidates. Full per-run detail:
  `--json` output (`results[]`).

Every padmix run ≥256 B and its verdict:

| VA range | B | Census hits | Verdict |
|---|---|---|---|
| `[0x4093DB1C,0x4093E000)` | 1252 | branch:1 (noise) | **PRIMARY** (§4) |
| `[0x40C1147C,0x40C118E0)` | 1124 | branch:1 + ptr_unaligned:1 (both noise) | **ALTERNATE** (§11) |
| `[0x40AD2768,0x40AD3CD8)` | 5488 | 0 | DISQUALIFIED — WAV1 audio silence (§6.1) |
| `[0x40AD4948,0x40AD5EB4)` | 5484 | ptr_unaligned:1 | DISQUALIFIED — WAV1 |
| `[0x40AD6B24,0x40AD8090)` | 5484 | branch:4 (data words) | DISQUALIFIED — WAV1 |
| `[0x40AD8D00,0x40ADA280)` | 5504 | adr:1 (ASCII `"5k_r"`) | DISQUALIFIED — WAV1 |
| `[0x40D5DDA0,0x40D5EFD0)` | 4656 | branch:9, ptr_aligned:9, ptr_unaligned:4 | DISQUALIFIED — multiply-referenced buffer area (§6.4) |
| `[0x40AB0668,0x40AB10F4)` | 2700 | branch:1, ptr_unaligned:1 | DISQUALIFIED — zero entries of a live 24 B record table (§6.3) |
| `[0x40AB1868,0x40AB2300)` | 2712 | branch:1, ptr_unaligned:1 | DISQUALIFIED — same table |
| `[0x40C6621C,0x40C6630C)` | 240 | 0 | DISQUALIFIED — descriptor reserved fields (§6.2); also <256 B |
| `[0x40C67644,0x40C67734)` | 240 | 0 | DISQUALIFIED — same |
| `[0x40C6888C,0x40C6897C)` | 240 | 0 | DISQUALIFIED — same |
| `[0x40CDD084,0x40CDD290)` | 524 | ptr_aligned:2 | DISQUALIFIED — referenced from a pool word at `0x40CDD068` **and** a `.data` slot at `0x40E18544` |
| `[0x40CDD478,0x40CDD590)` | 280 | branch:1, ptr_aligned:1 | DISQUALIFIED — `.data` slot `0x40E18548` points inside |
| `[0x40CDD6FC,0x40CDD884)` | 392 | ptr_aligned:1 | DISQUALIFIED — pool word at `0x40917000` points inside |
| `[0x40AE8F28,0x40AE90B0)` | 392 | branch:1 | DISQUALIFIED (judgment) — unused slots of an errno-string pointer array (pointers before **and** after the run, same string region); capacity not provable |
| `[0x40AF00C4,0x40AF01EC)` | 296 | branch:1 | DISQUALIFIED (judgment) — reserved fields between `{ptr,1,ptr,0x21,ptr}` struct entries |

Smaller census-clean padmix runs (196/136/128/124/120/116/108/104/100/96/92 B
etc.) are labeled `TOO-SMALL` (<212 B); their containers were **not**
analyzed and they are not recommended. Several sit in the same
resource/table regions as the disqualified runs above.

**The lesson for the C1 re-site:** the *largest* census-clean run (5488 B at
`0x40AD2768`) is audio silence inside an embedded WAV file. T-455's old
cave-safety checks ("no literal refs / no branches in") would have passed
it — exactly the gap that bit X127, in a new form. **Container analysis is
now a required gate, and it is in the script.**

## 4. The primary candidate — full ledger

**`[0x4093DB1C, 0x4093E000)`**, slice offsets `[0x93DB1C, 0x93E000)`,
**1252 B = 313 words, every word `0x00000000`** (verified byte-for-byte by
the script). 4-byte aligned; strictly inside `.text`; 1040 B margin over the
212 B blob.

### 4.1 What surrounds it (structure)

- Preceding indexed function: `FUN_4093dad4` `[0x4093DAD4, 0x4093DB18)`
  (disassembler layer, 68 B, 0 recorded direct callers — index blind spot,
  not "never called"). Its tail is a genuine epilogue:
  `0x4093DB10: E8BD41FC pop {r2,r3,r4,r5,r6,r7,r8,lr}`,
  `0x4093DB14: E12FFF1E bx lr`,
  last literal-pool word at `0x4093DB18` = `0x40E37BEC` (pool end
  `0x4093DB1C`). **The run starts exactly at the preceding function's
  literal-pool end** — the required "after the last pool word" condition.
- The run ends at the 4 KiB boundary `0x4093E000`, where a data table of
  packed records begins (`0x8101B107, 0x8400B0B0, 0, 0x7F759884, …`,
  incrementing first field). This is the classic code-section tail-padding
  shape: epilogue → pool → zero fill to the section boundary → data.
- Next indexed "function": `FUN_40b4ee92` @ `0x40B4EE92` — 2-mod-4, one of
  the index's three string/table-data artifact entries (INDEX.md
  limitation), **not real code**; the true successor content is the
  resource/data region. No indexed range overlaps the run (0 records).

### 4.2 Reference census (exact counts, whole-slice scope)

| Class | Hits inside the run | Notes |
|---|---|---|
| `B`/`BL`/`BLX(imm)` targets | **1** | word `0x8BF52591` at `0x40BF48C0` → target `0x4093DF0C`. **Noise:** the site is outside every indexed range, in the rodata gap, surrounded by random-looking data (`DD37B1D3 A5E531AB 299EEB2C F32698EF [8BF52591] 2586F825 009BBBFA B70297B9`) — a branch-mask match on a data word, not a control-flow edge. Pinned in `ledger.noise.cand1_branch_hit`. |
| `LDR Rd,[pc,#imm]` pool slots | **0** | 184,945 sites scanned |
| `LDRD`/`STRD` literal slots | **0** | 20 sites scanned |
| `ADR`/`ADD`/`SUB Rd,pc,#imm` | **0** | 1,664 sites scanned |
| `MOVW`/`MOVT` adjacent pairs | **0** | plus 0 near-pairs (4-word window) |
| raw LE words = any address inside (or `\|1`), aligned | **0** | 3,727,616 positions |
| raw LE words, unaligned | **0** | 11,182,845 positions |
| index callees landing inside | **0** | 93,117 direct edges |
| overlapping indexed ranges | **0** | 34,446 ranges |

### 4.3 Neighbourhood negatives (stronger than the per-run census)

- **0 literal-pool values anywhere in the slice point into
  `[0x4093D000, 0x40941000)`** — not the run, not the function, not the
  adjacent table (script `ledger.survivor_negatives`, fail-closed).
- **0 `MOVW`/`MOVT` adjacent pairs build any value in
  `[0x4093D000, 0x4098B200)`** (the whole table region up to the hole).
- **0 raw words at any byte offset (incl. `|1`) equal `0x4093DB1C`,
  `0x4093DB18`, `0x4093DB14`, `0x4093DAD4`, or `0x4093E000`** — checked
  separately over all 14.9 M positions.
- The **only** literal references into the entire ~300 KB table region
  `[0x4093E000, 0x4098B200)` are two pool words, `0x4096D850` and
  `0x4098B1F0`, loaded at `0x40071028`/`0x4007102C` by `FUN_40070ff0`,
  which computes `count = (0x4098B1F0 − 0x4096D850) >> 3` and binary-searches
  8-byte entries in **`[0x4096D850, 0x4098B1F0)`** — a range starting
  **`0x2FD34` bytes above the primary's end**. The primary is not inside any
  literally-referenced table.

### 4.4 Boot lifetime, stage coverage, reach

- No accept-tail copy/zero destination intersects the run (§7).
- **No thrMboot stage-sum range covers the run** (§8): it lies in the gap
  between the A-band end `0x93DA00` and the hole start `0x98B200`. It IS
  inside the `+0x200` entry verifier's whole-image budget (§8.3) — a covered
  cave is fine; the builder recomputes.
- ARM `B` reach (±32 MB, recomputed mechanically):
  - site `0x4020F76C` → cave base `0x4093DB1C`: delta **+7,529,384
    (`0x72E3A8`)** ✓ (trampoline `b 0x4093DB1C` encodable);
  - cave (worst case: last run word `0x4093DFFC`) → stock tail
    `0x402093CC`: delta −`0x734C38` ✓;
  - cave → `PB_DrawFilmSimuFilter` `0x405621D4`: delta −`0x3DBE30` ✓.
  For the actual 212 B blob at the run base the return deltas are smaller.
- Stock-bytes hashes: full run
  `c8480951197fbce4ebab9923b03fecb68cd29cc03a8aec33566ca90b604f19b0`;
  212 B blob range `[0x4093DB1C, 0x4093DBF0)`
  `f59194106e93b4b8bfc8b4347ce1f7992e383eef8e1526fce5ee65ba3ed35096`.

## 5. Ranking rationale

1. **Primary `[0x4093DB1C,0x4093E000)`** — code-section tail padding after a
   proven epilogue + pool; pure zeros; the strongest neighbourhood negatives
   (nothing points anywhere near it); no stage-sum coverage (fewer recomputed
   words); largest final-clean run.
2. **Alternate `[0x40C1147C,0x40C118E0)`** — rodata inter-group padding
   (§11); equally unreferenced but inside a dense string region and inside
   stage29.B.
3. Everything else is disqualified (§3, §6), a data table, or <212 B. No
   dead-code region was analyzed as a cave class (would need its own
   reachability proof; not needed — two padding survivors exist).

## 6. Disqualification ledger (the negative evidence that matters)

### 6.1 The AD runs are ONE embedded RIFF WAVE file (kills the 5488 B "best" run)

Bytes at `0x40AD1AC0` (all asserted in the script):

```
0x40AD1AC0: 46464952 "RIFF"  size 0x000087A6
0x40AD1AC8: 45564157 "WAVE"  20746D66 "fmt "  0x10 (16)
0x40AD1AD4: 0x00010001 (PCM, 1 ch)  0x0000BB80 (48000 Hz)  0x00017700 (96000 B/s)
0x40AD1AE0: 0x00100002 (align 2, 16-bit)  61746164 "data"  size 0x00008782
```

→ audio data chunk **`[0x40AD1AEC, 0x40ADA26E)`**. The four "periodic
coefficient records" (headers `0x00190000 0x004E004B …` at `0x40AD1AF8`,
`0x40AD3CD8`, `0x40AD5EB4`, and a halfword-shifted match at `0x40AD808E`)
are the **attack transients of repeated beeps**; the 5.5 KB zero runs between
them are **silence inside the audio data**. A playback reader consumes the
chunk end-to-end from the container base — no pointer into the silence is
needed, which is why the census showed 0–4 noise hits. Placing code there
violates "never read as data" (it would be *played*). The corrected hole end
`0xADA200` sits `0x6E` bytes **before** the WAV end `0xADA26E` (so the WAV's
last `0x6E` bytes are outside the hole, covered by no stage sum); the last
padding run ends at `0x40ADA280`, where a pointer table starts
(`0x40ADA280: 0x40ADA4A8, 0x40ACADED, …`).
The four "BL" hits into `0x40AD6B24` are data: two are the **low word of the
IEEE754 double 1e-4** (`0x3F1A36E2EB1C432D`, repeated in a math-constant
table at `0x403C6150`/`0x403C6B20` next to `0x3FF00000` = 1.0 and
`0x3F50624D` = 0.001); the other two sit in the font/ramp data region.
The `adr:1` hit word `0x725F6B35` is ASCII `"5k_r"`.

A second WAV sits at `0x40AB2300` (RIFF size `0x718`, data size `0x6F4` →
data `[0x40AB232C, 0x40AB2A20)`); the 108 B run at `0x40AB29D4` is inside it.

### 6.2 The three 240 B runs are descriptor reserved fields

Each is preceded within 32 B by the identical signature
`{0x40C661B0, 0x407AE6B0, 0x407AE83C, 0x400ACB44}` (shared base + handlers +
arg) — fixed-size message/command descriptor entries (names like
`"viewMessage"`, `"recvCommand"` nearby), read via table+index. The zeros
are unused payload/reserved fields, not free space. (Also <256 B.)

### 6.3 The AB runs are zero entries of a live 24-byte record table

The runs start exactly on a record boundary after the repeating record
`EFED0000 DFD9E428 EFEDE428 10130000 20271BD8 10131BD8`, and
`[0x40AB0668,0x40AB10F4)` ends **mid-record**: the next three words are the
record tail `10130000 20271BD8 10131BD8`. So the "padding" is 112½ all-zero
entries of a table a reader walks by base+index. Disqualified.

### 6.4 The `.text`-tail run `[0x40D5DDA0,0x40D5EFD0)` is referenced buffer area

9 aligned pointer hits load **three distinct addresses inside it**
(`0x40D5DDA0` ×5 pools at `0x4000DCBC/0x4000DD54/0x4000DDE4/0x4000DDF4/
0x4000DE08`, `0x40D5DDAE` at `0x4000DEEC`, `0x40D5DE24` ×3). It immediately
follows the OTP-variant pointer table (`0x40D5DD78` header, 15 refs;
pointers to `"V50M"…"OTP_INVALID"` at `0x40ADC2xx`) and the ThreadX
copyright/`"BkPrintFull"` strings. It is a zero-initialized buffer/array
region, not padding. (Its 9 "branch" hits are mostly the repeated data word
`0x5B000A64` in rodata tables — but the pointer hits alone are decisive.)

### 6.5 Const-fill runs

`DATA-TABLE`: gamma ramps (`0x…4000` family, period `0x300`), image/font
fills (`0x0D0D0D0D`, `0x25252525`, `0x23232323`, `0x0C0C0C0C`), packed
pairs (`0x00640064`), masks (`0x80808080`, `0x000000FF`). Structured data
read by index even where the census finds 0 direct refs. Not caves.

## 7. Boot-time lifetime census (accept tail and friends)

Decoded fresh from the slice; every word and pool value below is asserted in
`boot_lifetime()` (fail-closed). The accept tail after the entry verifier:

| # | Loop (code range) | Source | Destination | Intersects primary/alternate? |
|---|---|---|---|---|
| 1 | bootstrap copy, setup `0x400005F0..0x400005FC`, body `0x40000604..0x4000061C` | `[0x40E37C00, 0x40E38274)` (`lr` = pool `0x400007D0`) | `[0x3F000000, 0x3F000674)` (pools `0x400007AC`/`0x400007A4`) — **0x674 B** | **No** (dst outside APP span) |
| 2 | second copy, `0x40000640..0x40000664` | `r4 = 0x40E38274` | `[0x3F00E000, 0x3F00E000)` — **zero-length in stock** (both pools `0x400007B0`/`0x400007B4` = `0x3F00E000`) | **No** |
| 3 | zero fill, `0x40000668..0x40000680` | — | `[0x3F00E000, 0x3F00E700)` (pool `0x400007D8`) | **No** |
| 4 | **`.bss` zeroing**, `0x40000684..0x400006C0` | — | `[0x40E37C00, 0x40E68880)` = `t[7]` … `align64(t[11])` (`t[7]=0xE37C00`, `t[11]=0xE68858`), 16-byte stores | **No** (both candidates < `0x40D5EFD0` < `0x40E37C00`) |

Then `0x400006C4: b 0x40000724` skips the dead block
`[0x400006C8, 0x40000724)` (the X127 rescue used it volatilely; it is below
`.text` start anyway), hook install `bl 0x40000918` (writes
`[0x40000BC0, 0x40000BCC)` — below `.text`), ROM `0x788` cache
clean-and-invalidate (pool `0x400007E8`), and `0x4000078C: blx r3` with
`r3 = 0x40000000` (APP entry).

**Note for the record:** loop 1's source end `0x40E38274` is exactly the old
C1 cave VA — the failed cave sat immediately after the 0x674-byte bootstrap
data block, inside `.bss`, inside `crt_thr`'s stack. Both new candidates are
~1.4 MB below `.bss`.

Other boot-stage writers examined:

- **Loader NAND→RAM copy** (`0x400004C8: bl 0x400008E8`, destination
  `ip = sector<<9 + 0x40000000`): writes the image itself — this is how the
  cave bytes arrive. Per F119/T-364 (T-461 build manifest defect table) the
  bootloader copies the flashed APP **before CodeSentry is programmed** and
  the APP boots with cold caches; stock's clean boot with the fence
  live-enabled is consistent. *Cited, not re-derived here* (§12).
- **thrMboot stage sums** (`0x4000F064`): read-only over image/NAND bytes.
  The hook+8 kernel (`0x40029E04`) stores only into the scratch accumulator
  `[0x40000C00, 0x40000C80)` (stores at `0x40029E54`, `0x4002A12C/130`,
  `0x4002A14C/150`); its read callback is an indirect `blx ip` via
  `[0x40000C9C]` (header function pointer — runtime target UNKNOWN
  statically, but the decoded argument flow is a read). The per-stage
  `bl 0x40002924` is **I-cache maintenance by VA** (MCR `c7,c5,1`/`c7,c5,7`,
  DSB/ISB) — no data write. D-band helpers (`0x4002A7BC` etc.) range-check
  and sum; no `.text` store.
- **Reset handler** `0x40000EC0`: `sp`-relative `0xEFEFEFEF` fills in
  `0x3F01xxxx` (T-468 §4, cited; outside the APP span).

**Scan scope / blind spots:** the above is a decode of the boot path in the
APP slice plus the cited ROM/UPD facts. It cannot exclude indirect/computed
stores, DMA, other boot stages (first-stage UPD, BootROM), other cores
(Linux), or runtime self-patching anywhere in the image. Supporting
(not exhaustive) evidence: region 0 is write-monitored (mask `0x7FFF`,
T-371/T-436 live config) and the S75–S77 arc wedged on a store to an APP
code address, while stock boots and runs cleanly — consistent with **no
stock runtime writer into region 0**. A literal scan alone cannot prove
that; the fence argument is why the flashed-image delivery class is the safe
one (§9).

## 8. Stage-sum coverage map (re-derived, with spot reproduction)

### 8.1 Table consumption (decoded, not inherited)

`thrMboot` reads the table at `0x40000B00` (`t[k] = [0x40000B00+4k]`):
`t[0]=6` (count), `t[1]=0x98400500` (bitmask → stages {9,11,23,28,29,32}).
Iteration *k* reads words `8+4k … 11+4k` as the **A/B/C/D end** values
(`ldr r3,[r5,#0x20/0x24/0x28]`, `ldr fp,[r5,#0x2c]`; `r5 += 0x10` per
iteration at `0x4000F304`); starts chain from the previous ends; the
expected-word pointer starts at `table + t[0]*5` words (`0x40000B78`) and
reads `+0x1C` → words 37…42 (`0x40000B94..0x40000BA8`), advancing one word
per stage. **A/B/C are sector numbers (×`0x200`)** — B/C arguments go
through the same sector-based hook as A; D is a byte offset aligned up to
64; the stage-11 hole is `[floor([0x4000F378]/0x200),
floor([0x4000F37C]/0x200)) × 0x200` = **`[0x98B200, 0xADA200)`**, summed once
(the `sl` latch). Note the truncation (lead correction, re-derived):
`[0x4000F378] = 0x98B3FF → 0x4C59` sectors, `[0x4000F37C] = 0xADA280 →
0x56D1` sectors; the raw literals' low bits (`0x1FF`, `0x80`) are dropped by
the `sdiv`, so the byte ends are `0x98B200` and `0xADA200`, **not** the raw
literal values. All consumption words are pinned in `stage_coverage()`.

### 8.2 Derived ranges (image offsets; add `0x40000000` for VA)

| Stage | Expected @ word | A | B | C | D (beyond slice) |
|---|---|---|---|---|---|
| 9 | `0x8E05` @ `0x40000B94` | ∅ (entry/loader sum) | ∅ | ∅ | ∅ |
| 11 | `0xBDE6` @ `0x40000B98` | `[0xB9800,0xD3A00)` | `[0xAEE000,0xAF2200)` | `[0xD66400,0xD6CA00)` | `[0xE68880,0xE6A240)` + hole `[0x98B200,0xADA200)` |
| 23 | `0xCD8F` @ `0x40000B9C` | `[0xD3A00,0x1ED200)` | `[0xAF2200,0xB18400)` | `[0xD6CA00,0xD7AC00)` | `[0xE6A240,0xFD1140)` |
| 28 | `0xD350` @ `0x40000BA0` | `[0x1ED200,0x3FFE00)` | `[0xB18400,0xB8F200)` | `[0xD7AC00,0xE03C00)` | `[0xFD1140,0x13AB700)` |
| 29 | `0x9677` @ `0x40000BA4` | `[0x3FFE00,0x66C000)` | `[0xB8F200,0xC20E00)` | `[0xE03C00,0xE17C00)` | `[0x13AB700,0x14DA2C0)` |
| 32 | `0xB757` @ `0x40000BA8` | `[0x66C000,0x93DA00)` | `[0xC20E00,0xD5D600)` | `[0xE17C00,0xE37A00)` | `[0x14DA2C0,0x14FB780)` |

**Spot re-derivation (independent of T-468):** the 16-bit byte-add over
stage 11's in-slice ranges (A+B+C+hole) reproduces the table word
**`0xBDE6` exactly** (script asserts it; an A-end +1-sector mutant moves it
off — address/base mutant gate). The D band lies beyond the slice
(`0xE68880` > `0xE38400`); its contribution is 0 mod 2¹⁶, consistent with
T-468's exact absolute reproduction. T-468's prose "5-word rows from word 8"
is loose; the consumption above is what the instructions do (the first
4-word group is the starts, giving stage 9 empty ranges).
**Honest limitation:** the spot sum does **not** discriminate the hole's
byte end — the disputed `0x80` bytes `[0xADA200, 0xADA280)` are the all-zero
tail of the last padding run, so both ends give `0xBDE6` (the same
uninformative-boundary effect T-468 §5 recorded for a hole-end shrink). The
`0xADA200` end rests on the `sdiv` decode at `0x4000F0A4/0xB4`, not on the
checksum.

### 8.3 Coverage of the candidates + builder implications

- **Primary `[0x93DB1C,0x93E000)` (offsets): covered by NO stage range** —
  it sits in the gap between A-end `0x93DA00` and hole-start `0x98B200`
  (B starts `0xAEE000`, C starts `0xD66400`, D starts `0xE68880`).
- **Alternate `[0xC1147C,0xC118E0)`: inside stage29.B** `[0xB8F200,0xC20E00)`.
- **`+0x200` entry verifier:** its sector budget re-derives mechanically to
  `(([0x400007A4]+[0x400007A8])−[0x400007AC]) + ([0x400007B0]−[0x400007B4])
  = 0xE38473` bytes → `0x71C2` sectors = **`0xE38400` = the whole slice**
  (script asserts equality with the slice size). First pair
  `(t[4],t[8]) = (7, 0x5CC)` → `[0xE00, 0xB9800)` (T-466's decode, spot
  re-read here). The full pair-walk semantics (hole skipping, runtime
  scratch at `0x40000AD0`) are T-466/T-468's verified territory, cited not
  re-derived; the budget pin shows every in-slice cave is inside the entry
  sum's coverage. T-468 verified the old cave (sector `0x71C1`) moved the
  entry sum by exactly its byte delta.
- **Builder implications (C1 re-site at the primary):** changed bytes =
  site word `0x4020F76C` (inside **stage28.A**) + 212 B cave (inside **no**
  stage range). Recompute: entry sum `[0x40000B94]`, stage-28 word
  `[0x40000BA0]`, and whole-APP `cksum2` (header `+0x44`; the final check's
  `0x4002A174` path). `cksum1` (bytes < `0x40000`) is untouched. With the
  alternate, also recompute stage-29 `[0x40000BA4]`. The first stage (UPD)
  and the NAND reserved-block header are never touched (AGENTS.md).

## 9. CodeSentry delivery constraint (Finding F119)

Both candidates lie **inside region 0** `[0x40001820,0x40D5EFD0)`, which is
write-monitored in the live-observed config (T-371 R12 / runbook S80:
regions 0+1 enabled, write mask `0x7FFF`, read mask `0x0000`); the S75–S77
arc wedged on a store to an APP code address (hit→hang delivery remains
UNKNOWN as pre-declared, but the wedge was observed). Consequences:

1. The cave **must be delivered as flashed image bytes** (the T-455/T-461
   class): the bootloader's NAND→RAM copy precedes CodeSentry arming
   (F119/T-364, T-461 manifest), so the cave arrives without a monitored
   runtime write. This is the same logic that already covers the C1 site
   word itself (also inside region 0).
2. **No volatile runtime patching of the cave or site** (H12-window writes
   into region 0 are the CLOSED wedge class; the window cannot place a
   region-0 cave anyway).
3. Stock's clean operation with the fence enabled is supporting evidence
   that no stock code writes into region 0 at runtime — i.e., nothing will
   zero or overwrite the cave after boot (the X127 failure mode). This is
   an inference from the live record, not an exhaustive static proof (§12).

The old cave `0x40E38274` was *outside* region 0; the new one is inside.
For the flashed build that changes nothing (pre-Sentry copy); it only
removes delivery options that were already closed.

## 10. Stacks / heaps

- The live crash dump (2026-12-30 report §3) put `crt_thr`'s stack at
  `[0x40E381CC, 0x40E385CB]` with its `"THRD"` control block at
  `0x40E385D4` — **inside `.bss`** `[0x40E37C00,0x40E68880)`, which is
  disjoint from both candidates (both end below `0x40D5EFD0`).
- No statically identifiable stack/heap/pool region intersects either
  candidate: the raw-pointer census (incl. `.data` slots, unaligned, `|1`)
  found **zero** words pointing into the primary, and the only `.data`
  pointers found near any candidate pointed into the *disqualified* CDD
  runs (`0x40E18544/48`). ThreadX byte pools/heaps observable in the record
  live in `.bss`/`.data`.
- A runtime stack or heap placed over the primary would require runtime
  writes into region 0 → the fence argument (§9) says stock does not do
  that.
- **Blind spots:** runtime allocations through computed pointers, pools
  whose base is built arithmetically, and any writer outside the decoded
  boot path are not excluded by a static census; the fence inference is
  supporting evidence, not proof.

## 11. The alternate — `[0x40C1147C, 0x40C118E0)`

Slice offsets `[0xC1147C, 0xC118E0)`, **1124 B = 281 zero words**. Stock
SHA-256 (full run):
`fbda37b52c495cca75d5f39d05ced93ad14380b904e2b58b8b0edec47892cd2b`;
212 B blob SHA identical to the primary's (212 zero bytes).

- Context: padding between two **individually referenced** rodata string
  groups — the IES-parameter name pool. Before: `"appDvsRoGet"`,
  `"appDvsPiProGet"`, `"appIsPvCfg"`, `"appIsLoadIESParam"` (ends
  `0x40C1147B`); after: `"appIsLoadRes"` @ `0x40C118E0`, `"IsResSet"`,
  then `{0x40,0x40,0x40}`, `"START"`, `"IES "`. Every string base in the
  neighbourhood has its **own** LDR-literal sites in `0x4063Axxx..0x4063Fxxx`
  (e.g. `0x40C11440` ×3, `0x40C118E0` ×1); **no pool value points into the
  gap** (fail-closed ledger check). Individually addressed strings ⇒ no
  table scan spans the gap.
- Census hits (2, both provable noise, pinned in the ledger):
  - branch-mask word `0xCA007AC6` at `0x40BF29CC` — unindexed rodata gap,
    random-data context;
  - unaligned word `0x40C116EF` at `0x400478D2` — the **straddle of two real
    instructions** in `FUN_4004781c`: `0x400478D0: 16EF4074 uxtbne r4,r4`
    and `0x400478D4: 15C340C1 strbne r4,[r3,#0xc1]`; bytes
    `EF 16 C1 40` read as `0x40C116EF`. Coincidence, not a pointer.
- Index neighbours are meaningless here (prev `FUN_40be757c` ends
  `0x40BE75BC`, next artifact entry `0x40DB614A`); 0 overlapping ranges.
- Stage coverage: **stage29.B**; entry budget covers; reach: site→cave
  delta +10,493,192 (`0xA01C08`) ✓, cave→stock ✓, cave→PB ✓.
- Why second: it sits inside a dense live rodata region (a future build
  could grow strings into the gap — irrelevant for a pinned 2.00 mod, but
  the primary's section-boundary padding is the cleaner class), and it
  needs one more recomputed stage word.

## 12. What was NOT verified

1. **Computed-base readers.** The primary's main residual: the subtable at
   `0x4093E000` has **no static reference at all** (no pool word, no raw
   word, no MOVW/MOVT pair). If a consumer exists, it computes the base
   arithmetically; such a reader *could* in principle span below its own
   start into the padding. It would have to cross the preceding function's
   code and pool — implausible, not excluded. The only literally-referenced
   consumer in the region searches `[0x4096D850,0x4098B1F0)`, far above.
2. **Thumb coverage.** The census decodes A32 at aligned positions only.
   Thumb readers/branches are invisible except via the `|1` pointer scan.
   Spot Thumb decodes near the candidates yielded text garbage, not code;
   no systematic Thumb sweep was run.
3. **Indirect references.** Register-offset PC-relative forms, base+index
   addressing, non-adjacent MOVW/MOVT beyond the 4-word near-pair window,
   and runtime-computed pointers are not covered. "0 hits" is scoped to
   the census classes in §2, never "never referenced".
4. **Runtime-only writers.** DMA, other cores (Linux), other boot stages
   (UPD/BootROM beyond the cited facts), self-modifying code: not excluded
   statically. The CodeSentry fence + clean stock boot is supporting
   evidence (§9), and the pre-Sentry copy order is **cited** from
   F119/T-364/T-461, not re-derived here.
5. **Index blind spots.** 38.5 % entry-range / 50.35 % all-range coverage;
   direct `BL`/`BLX(imm)` edges only; `FUN_4093dad4` has 0 recorded callers
   (may be indirect-called); the "next function" neighbours of both
   candidates are 2-mod-4 data artifacts.
6. **Entry-verifier pair walk.** Only the sector budget and first pair were
   re-derived mechanically; the full walk (hole skip, runtime scratch) is
   T-466/T-468's verified result, cited. Stage-11's D-band absolute and the
   beyond-slice D content are likewise T-468's (my spot sum covers the
   in-slice ranges exactly).
7. **On-device behaviour.** Nothing here proves the cave executes correctly
   on the camera, that the C1 gate passes at review, or that playback/UI is
   unaffected. Those belong to the Tier-3 RAM-test + observation sitting
   under the owner's go (HOLD stands; no live work in this task).
8. **The `.text`/rodata mix.** The fence region contains rodata (strings,
   tables) as well as code; "inside `.text`" here means inside the owner's
   stated range, not "inside an instructions-only section". The primary is
   after a code epilogue; the alternate is between rodata groups — both
   unreferenced, but the region is not pure instructions.

## 13. What the validator and blind auditor should re-derive first

1. Hashes (slice, index) and a fresh `--selftest` + scan run (§14).
2. **The primary's single branch hit is data, not code**: decode the context
   at `0x40BF48C0` independently; the noise classification is load-bearing.
3. **WAV1 arithmetic**: `"RIFF"` size `0x87A6`, `"data"` size `0x8782` →
   `[0x40AD1AEC,0x40ADA26E)`; confirm the four AD runs lie inside it (this
   is the biggest disqualification and the trap for any future census-only
   cave hunt).
4. **Accept-tail destinations from the pool words** — especially the
   zero-length second copy (`0x400007B0 == 0x400007B4`) and the `.bss`
   bounds from `t[7]`/`t[11]`; confirm no destination intersects either
   candidate.
5. **Stage-table consumption**: 4-word stride from word 8, B/C in sector
   units, expected words 37…42; the hole-end truncation (`0xADA280` raw →
   `0x56D1` sectors → `0xADA200` bytes); reproduce the stage-11 spot sum
   `0xBDE6` and run the A-end mutant (note: the spot sum cannot
   discriminate the hole end — the disputed 0x80 bytes are zero).
6. **Neighbourhood negatives**: 0 pool values in `[0x4093D000,0x40941000)`;
   0 raw words equal to the boundary addresses; the binary-search consumer
   `FUN_40070ff0` range `[0x4096D850,0x4098B1F0)` and its `>>3` count.
7. **B-reach arithmetic** for the site→cave and cave→{stock, PB} deltas.
8. The alternate's straddle proof (`0x400478D0/D4` instruction words).
9. The CodeSentry delivery constraint is **cited** (F119/T-364/T-461,
   runbook S80) — if the validator wants it independent, re-read the live
   register record and the T-364 copy-order evidence; it was not re-derived
   in this task.

For the blind auditor: the neutral claim cards are (a) the primary range +
stock hash + census counts, (b) the WAV containment fact, (c) the accept-tail
destination table, (d) the stage coverage map — all re-derivable from the
pinned slice without this report's interpretations.

## 14. Reproduction

```bash
.venv/bin/python3 scripts/disassembly/t471_text_cave_scan.py --selftest   # 23 checks
.venv/bin/python3 scripts/disassembly/t471_text_cave_scan.py              # human report
.venv/bin/python3 scripts/disassembly/t471_text_cave_scan.py --json       # full ledger
```

- Script SHA-256:
  `a5365e88e9e7cfccfedf9da199fb84b4699337caed74e40be2df63ed2a0f3a82`
- Runtime ≈ 45 s per full scan (M-series macOS, Python 3.12.12,
  capstone 5.0.7); read-only; fails closed on any hash/pin mismatch.
- Selftest includes decoder controls (stock site `B`, old trampoline `B`,
  BLX H=1, LDR-lit, LDRD-literal vs LDRH-class exclusion, ADR ADD/SUB,
  MOVW/MOVT splits), end-exclusive boundary checks, and address/base
  mutants: `.bss`-end +`0x40`, stage-11 A-end +1 sector, WAV size +4, the
  VA-vs-offset coverage mutant (the T-471 first-pass bug, now pinned), and
  the hole-end truncation pin (`[0x98B200, 0xADA200)`, lead correction).
- Two first-pass defects were found and fixed in this task's own script
  before handoff (recorded for transparency): (1) stage coverage was
  compared in VA against offset ranges (everything showed NONE); (2) the
  WAV2 size word was read at the tag address, producing a garbage chunk end
  that swallowed the image. Both are now covered by selftest pins.

## 15. Single best next experiment

**Close the primary's one residual: find (or rule out) a consumer of the
`0x4093E000` subtable.** Smallest form: a targeted Ghidra/REA data-flow pass
on the table's first records (`0x8101B107…`) and a scan for arithmetic
producing `0x4093Exxx` bases (MOVW/MOVT of `0x4093` halves + add/sub chains),
plus a Thumb-mode sweep of `[0x4093D000, 0x40941000)`. If no consumer spans
below `0x4093E000`, the primary's "never read as data" claim upgrades from
PROVISIONAL to CONFIRMED-static, and the C1 re-site design (T-455 shape,
212 B blob at `0x4093DB1C`, trampoline `b 0x4093DB1C` at `0x4020F76C`,
recomputed entry + stage-28 + cksum2 words) goes to the validator and
plan-critic. No live work; HOLD stands.

---

*Deliverables: this report + `scripts/disassembly/t471_text_cave_scan.py`
(hash above). Files left uncommitted for the lead. No other agent's files,
indexes, ledgers, or canonical records were touched.*

---

## 16. Addendum (2026-12-30, lead follow-up) — resource-region reader bounds

**Scope:** offline, static, read-only; the one bounded residual from §12
item 1. New script `scripts/disassembly/t471_region_reader_bounds.py`
(SHA-256 `4d69d94ee6ac0fa4c98f957925a4fe2ad9c8464d5ada069f751658a41101d6a6`,
`--selftest` 22 checks PASS, full census green, hash-gated). This section is
appended; §§1–15 are unchanged.

**Question:** can any reader of the resource region at/above `0x4093E000`
read below `0x4093E000`, in particular into the cave
`[0x4093DB1C, 0x4093DBF0)`?

### 16.1 Item 1 — the `0x4090D16C` "pointer table": REFUTED as a pointer

The words around `0x4090D16C` are a **VFP double-precision constant pool**,
not a pointer table. The 8-byte element at `0x4090D168` is
`{lo=0x00000000, hi=0x40965C00}` = the IEEE754 double **1431.0**; the
"entry `0x40965C00` at `0x4090D16C`" is its **high word**. The pool is
`[0x4090D0E0, 0x4090D1D8)` (31 doubles: …168.0, 6077.0, 1024.0, **1431.0**,
138.0, 137.0…), immediately after the VFP epilogue of `FUN_4090cdc8`
(`[0x4090CDC8, 0x4090D0DC)`): `0x4090D0D4: ECBD8B10 vpop {d8–d15}`,
`0x4090D0D8: E8BD87F0 pop {r4–r10,pc}`.

The consumer reads the pool **only** with `VLDR dX,[pc,#imm8]` (double,
U=1). The 1431.0 element is loaded at
`0x4090CFD4: ED9F6B63 vldr d6,[pc,#0x18c]` → pool
`(0x4090CFD4+8)&~3 + 0x18C = 0x4090D168`, and used as a **divisor**
(`0x4090CFD0: EE8BBB06 vdiv.f64 d11,d11,d6`); the whole function is
`vmul.f64`/`vdiv.f64`/`vcvt.f64.s32`/`vcmpe.f64` arithmetic. The script's
VLDR census finds **31** double loads into the pool, **all U=1 and
8-byte-aligned**; the pointer census (raw words at every offset, A32/T32
PC-relative, A32/T32 MOVW/MOVT) finds **0** references into the pool. The
value 1431.0 is never used as an address. **Item 1 settled: not a pointer;
no backward dereference.** (The blind audit's "aligned table entry pointing
into the same resource-like format" was a bit-pattern coincidence: the
double's high word `0x40965C00` happens to equal a resource-region address.)

### 16.2 Item 2 — every static reference into `[0x4093E000, 0x4098B200)`

Whole-slice census (A32 **and T32** LDR-literal/ADR/MOVW-MOVT, raw words at
every byte offset incl. bit 0, VLDR): **18 aligned raw words**, 1 A32 ADR
hit, **0** A32 MOVW/MOVT pairs, **0** T32 MOVW/MOVT pairs, 0 genuine T32
PC-relative sites outside the region. (5449 T32 "ADR/LDR" hits and 233
unaligned raw hits are **data-as-instruction noise**: the region is packed
data full of halfwords like `0xA9B0/0xAAB0` that match the T32 ADR mask, and
unaligned instruction straddles; the single A32 ADR hit word `0x725F6964` at
unindexed `0x40AF2704` is ASCII `"di_r"`.) The 18 aligned words:

| Site | Value | Classification |
|---|---|---|
| `0x400710E8` | `0x4096D850` | symbol-table **base** pool (consumer below) |
| `0x400710EC` | `0x4098B1F0` | symbol-table **limit** pool |
| `0x401F32B4` | `0x40977000` | pool word, **no LDR-literal site loads it** (dead/computed); high region |
| `0x4090D16C` | `0x40965C00` | double 1431.0 high word (§16.1), not a pointer |
| `0x409CEB28`,`0x409EBA78/7C`,`0x409F3F64`,`0x409FD2E0`,`0x40A06924` | `0x409840xx/0x409841xx` | data-region words → upper resource |
| `0x40AA5034`,`0x40B29364`,`0x40BEB170` | `0x4097CEDF`,`0x409837F0`,`0x4097BC3F` | data-region words (odd = string ptrs) → upper resource |
| `0x40DBA5D8`,`0x40DBAF68/7C`,`0x40DC4794`,`0x40DE2F50` | `0x40984A8C`,`0x40975696`,`0x40972392`,`0x40980467`,`0x40974093` | `.data` slots → upper-resource strings/records |

**No aligned word anywhere in the slice points into `[0x4093E000,
0x40965C00)`** (the lower region, including the `0x4093E000` packed table);
the minimum referenced value is `0x40965C00` (the double coincidence) and
the lowest genuine pointer base is `0x4096D850`. Every consumer is based
≥ `0x4096D850` and reads forward, **except** the symbol table, which reads
backward into code but is data-bounded (§16.3).

### 16.3 The symbol table IS a backward reader — but bounded below the cave

`FUN_40070ff0` binary-searches `[0x4096D850, 0x4098B1F0)`,
`count = (limit−base)>>3 = 15156` 8-byte elements
(`0x40071030: E0603003 rsb r3,r0,r3`; `0x40071034: E1A031C3 asr r3,r3,#3`).
The search index is forward and bounded (`0x40070ED0: E08A5184
add r5,sl,r4,lsl#3`, `mid ∈ [0,count−1]`). Each element's word0 is a
**signed relative offset**, decoded by the element reader `0x40070E8C`:

```
0x40070E8C: E5903000  ldr   r3,[r0]            ; element word0
0x40070E90: E3130101  tst   r3,#0x40000000     ; bit30
0x40070E94: 13833102  orrne r3,r3,#0x80000000  ; bit30=1 -> set bit31 (negative)
0x40070E98: 03C33102  biceq r3,r3,#0x80000000  ; bit30=0 -> clear bit31 (positive)
0x40070E9C: E0800003  add   r0,r0,r3           ; target = element_addr + signed offset
```

and the decoded target **is dereferenced** (`0x400710A0: E594004C
ldr r0,[r4,#0x4c]`; `0x400710A4: E5903000 ldr r3,[r0]`). So this reader
*can* read below `0x4093E000` — and in fact **all 15156 offsets are
negative**: it is a relative **function-pointer / symbol table** (word1 =
odd string pointers `0x80B1xxxx`/flags; **10128** decoded targets are exact
indexed function entries). Decoded targets span
**`[0x400496A8, 0x4093C290]`**, all in the code region below `0x4093E000`.

**The bound that protects the cave:** the maximum target is
**`0x4093C290` = `FUN_4093c290` `[0x4093C290,0x4093C2D0)`**; the cave starts
at `0x4093DB1C`, **`0x188C` bytes above the highest target**. **Zero** of the
15156 targets lands in `[0x4093DB1C, 0x4093DBF0)` (script asserts
`targets_in_cave == 0` and `max_target < cave_start`, fail-closed).
`FUN_4093dad4` (`0x4093DAD4`, the function immediately before the cave) is
**not** a target. The targets are fixed by the stock element words and
element addresses; the C1 patch changes neither (it edits only the site word
`0x4020F76C` and the cave bytes), so the bound holds for the patched image.

### 16.4 Item 3 — record structure

- **Symbol table** `[0x4096D850,0x4098B1F0)`: 8-byte elements
  `{word0 = signed relative offset to a function, word1 = name-string
  pointer (odd) or flag 0x1}`, 15156 elements, count derived as `(limit−base)>>3`.
  No header length field; the count comes from the base/limit pools. The
  offsets are data, bounded as above; no count/length makes a reader step
  into the cave.
- **The `0x4093E000` packed table**: heterogeneous packed data (the
  `0x8101B1xx` words recur at variable strides — dense `0xC` blocks and
  `0x24`-spaced headers — not a uniform fixed-stride array). **No static
  base reference points to it or to anything in `[0x4093E000,0x40965C00)`**;
  no consumer of it was identified. It is forward-packed; no backward-walk
  code (`sub rX,rX,#stride`, `ldmdb`/`ldm` downward writeback, negative-index
  `ldr`) anchored to it was found. A data-driven length could only walk
  below `0x4093E000` if some consumer read it backward — none is evidenced.

### 16.5 Verdict (scoped)

**Cave CLOSED (static, data-bounded): no reader reaches
`[0x4093DB1C, 0x4093DBF0)`.** This is the conclusion of (A) for the cave,
**but (A)'s premise "every consumer reads at/above its own base with
non-negative offsets" is REFUTED**: the resource region's relative-offset
symbol table genuinely reads *backward* into code (`0x40070E8C` signed
offset, dereferenced at `0x400710A4`). It is **not (B)** (no target lands in
the cave; max target `0x4093C290` is `0x188C` below the cave start) and
**not (C)** (the consumer is fully resolved and its targets enumerated).
The cave's safety rests on two independent facts: (1) **0 static references**
to the cave in every census class (A32+T32 literal/PC-relative/MOVW-MOVT,
raw words at every offset incl. bit 0, VLDR), matching the blind audit; and
(2) the only backward reader's targets are **data-bounded to ≤ `0x4093C290`**,
strictly below the cave. The `0x4090D16C` "pointer" is refuted (double
1431.0). The alternate `[0x40C1147C,0x40C118E0)` is likewise far above all
symbol targets and individually-referenced-string padding (§11); the primary
remains better placed (section-boundary padding, no stage-sum coverage,
`0x188C` above the highest symbol target).

**Scan scope:** whole 14,910,464-byte slice; aligned A32 + every-halfword T32
+ every-byte-offset raw words + A32 VLDR-double; symbol-table targets
enumerated exhaustively (15156). **Blind spots:** fully computed register
bases (arithmetic not captured as literal/MOVW-MOVT/PC-relative) targeting
the lower region with a backward walk; register-offset addressing forms not
bounded; other cores (Linux), DMA, runtime-only writers; the unidentified
consumer of the `0x4093E000` packed block (no static base reference exists,
so a computed-base reader is conceivable but unevidenced, and would have to
read backward below its own base to threaten the cave). The symbol-table
bound is **data-dependent** (stock offsets); a different firmware build with
different offsets could retarget it — not the pinned 2.00 + C1 case.

### 16.6 What was NOT verified (addendum)

1. The consumer of the `0x4093E000` packed block (no static reference; not
   identified). It does not threaten the cave unless it reads backward below
   `0x4093E000`, for which there is no evidence.
2. Computed-base readers reaching `[0x4093E000,0x40965C00)` via register
   arithmetic (invisible to the lexical census); other cores / DMA / runtime.
3. T32 coverage is a halfword census of the whole slice, but the resource
   region is data, so T32 hits there are noise; no coherent Thumb code was
   identified in the region (not exhaustively proven absent).
4. On-device behaviour: nothing here observes the camera; the bound is static.
5. The symbol-table target bound is stock-data-dependent (C1 preserves it).

### 16.7 Reproduction (addendum)

```bash
.venv/bin/python3 scripts/disassembly/t471_region_reader_bounds.py --selftest  # 22 checks
.venv/bin/python3 scripts/disassembly/t471_region_reader_bounds.py             # human
.venv/bin/python3 scripts/disassembly/t471_region_reader_bounds.py --json      # full ledger
```

Script SHA-256
`4d69d94ee6ac0fa4c98f957925a4fe2ad9c8464d5ada069f751658a41101d6a6`.
Pinned consumer words: element reader `0x40070E8C..0x40070E9C`, forward index
`0x40070ED0`, deref `0x400710A0/A4`, double load `0x4090CFD4`, VFP epilogue
`0x4090D0D4/D8`. Fail-closed asserts: `targets_in_cave==0`,
`max_target<cave_start`, all offsets negative, all pool VLDRs U=1/8-aligned.

**Single best next step (unchanged):** the residual is closed for the cave;
proceed to the C1 re-site design (212 B blob at `0x4093DB1C`, trampoline
`b 0x4093DB1C` at `0x4020F76C`, recompute entry + stage-28 + cksum2) →
validator → plan-critic. If the lead wants the `0x4093E000` packed-block
consumer identified for completeness, that is a separate bounded data-flow
task, not a cave-safety blocker. HOLD stands; no live work.