# T-480 (XHF-732) — proving-edit design: Q1 data-only revert verdict, Q2 display strings

**Task:** T-480 (Linear `XHF-732`, UUID `f6d96f62-5a97-4188-b709-d0d08b94bbfb`, team `XHF`).
**Role:** `disassembly-analyst`. **Mode:** static/offline Tier 0 only. HOLD stands on all live
camera/card/deployment/flash actions. No image was built, no `build/` byte written, no firmware
executed, no Linear write. **Outputs (this task only):** this report and
`scripts/disassembly/t480_proving_design.py` (SHA-256
`8172e7ab7e6620b792fd54c5309def9a61c48e3bea2b7bedb949657407cd3603`).

**Reproduce:** `python3 -B scripts/disassembly/t480_proving_design.py` → **59 PASS, 0 FAIL,
exit 0**, deterministic (two runs byte-identical; stdout SHA-256
`589c932948d6d28970fb68856003b55cb5d07806c2189fb32a2ddaab4bdaf704`). Inputs re-hashed in-run
(fail-closed): stock container `3c1c6629…5d68` (165,795,434 B), APP slice `80350bd2…d923`
(== container `[0x08FE3D20,0x09E1C120)`), `scripts/images/flash_gate.py` `57d24270…53b0`
(imported read-only; its `__main__` guard verified before import). Capstone 5.0.7. Branch
targets recomputed twice (script-local decoder vs `xhalf.branch_target`).

## What was NOT emulated or tested

- **No instruction-level CPU emulation and no execution of any kind.** All decode is Capstone
  5.0.7 static disassembly plus hand-checked bit fields and a software mirror of the version
  decision tree. Boot/verifier behaviour, the entry-verifier accumulator delivery, and the
  `thrMboot` runtime chaining were **not** executed; the stage model is taken from
  `flash_gate.py` and cross-checked against T-476's independent decode (PASS 36/36), not
  re-derived from emulator runs here.
- **No on-camera observation.** Menu navigation, the exact trigger that displays `ERROR!`, the
  identity of the `Test123` screen, font glyph rendering, and whether the owner can reach either
  string in normal use are **static inferences only** (see §3 reachability grades). The
  everyday menu labels of this camera are loaded at runtime from `A:\RO_RES\TXT\ENG.txt`
  (refs at `0x401F8238…`), so they are **not** APP-resident strings and cannot be the proving
  edit; this is stated as a finding, not worked around.
- **No candidate image was built and `flash_gate.py` was not run on any built image** (HOLD /
  Tier 0). Package stage/checksum words below are computed by re-summing patched in-memory
  byte arrays with the gate's own model; the predicted gate exit is a prediction, not a run.
- **UI message routing is not closed.** The sender/ordering of the offer (`0xF6000031`) and the
  confirm message that reaches the post-confirm builder (`0x405AEDAC`) were not resolved to a
  top-level UI entry; §1.4 states exactly what is and is not excluded.
- **The camera's installed APP build was not read.** All gate conclusions are for the held
  2.00.06 APP bytes.

---

## 1. Q1 — Pure data-only menu revert to genuine stock 2.00: **NO (refuted)**

**Verdict:** With zero code edits the running `CurrVer` stays `(2,0,6)` and the gate threshold
stays `#6`, so a genuine stock candidate (`NewVer=(2,0,6)`) is refused (`OlderVer`, return 1)
on every direct menu path found. **No pure data-only byte change in the APP slice can lower
the gate** (§1.2). The only gate-flipping edits are the two **instruction-word** bytes V2/V3
(code edits, violating Req 3) — and of those, **only V3 flips the gate** (§1.3). Grade:
**CONFIRMED** for the held bytes/exact paths censused; the absolute "no bypass exists anywhere"
claim is **PROVISIONAL** (bounded negatives in §1.4).

### 1.1 The gate, re-verified from primary bytes

`SetupMenuVersionUpCheck` at `0x40485F08` (extent `[0x40485F08,0x40486274)`):

| Site | Word | Instruction |
|---|---|---|
| `0x40486090` | `E3A03002` | `mov r3,#2` |
| `0x40486094` | `E3A02006` | `mov r2,#6` ← **V2 site** |
| `0x40486098` | `E3A06000` | `mov r6,#0` |
| `0x404860A0` | `E5C43003` | `strb r3,[r4,#3]` (CurrVer.major=2) |
| `0x404860A4` | `E5C42005` | `strb r2,[r4,#5]` (CurrVer.rev=6) |
| `0x404860AC` | `E5C46004` | `strb r6,[r4,#4]` (CurrVer.minor=0) |
| `0x404861F8` | `E5D43003` | `ldrb r3,[r4,#3]`; `cmp r3,#0`; `beq` OK @`0x40486200` |
| `0x40486204` | `E5D43007` | `ldrb r3,[r4,#7]` (NewVer.major); `cmp #1`; `bls` Older @`0x4048620C` |
| `0x40486210` | `E3530002` | `cmp r3,#2`; `bne` OK @`0x40486214` |
| `0x40486218` | `E5D43008` | `ldrb r3,[r4,#8]` (minor); `cmp #0`; `bne` OK @`0x40486220` |
| `0x40486224` | `E5D43009` | `ldrb r3,[r4,#9]` (rev) |
| `0x40486228` | `E3530006` | `cmp r3,#6` ← **V3 site**; `bls` Older @`0x4048622C` |
| `0x40486230`/`0x40486244` | —/`E3A00000` | OK path → `mov r0,#0` (log label `0x40BABF6D`, pool `0x404862C0`) |
| `0x4048624C`/`0x40486268` | —/`E3A00001` | OlderVer → `mov r0,#1` (label `0x40BABFA3`, pool `0x404862C4`) |

All five branch targets recomputed independently agree (`0x40486200→0x40486230`,
`0x4048620C→0x4048624C`, `0x40486214→0x40486230`, `0x40486220→0x40486230`,
`0x4048622C→0x4048624C`). Candidate `NewVer` is parsed from `H:\FW_TEMP.DAT` via
`0x405AE6E4` into `[r4+7..9]` (T-392 §3.2, re-verified context). The on-screen failure for a
refusal is the Fail drawer / message `0xF6000032` (§1.4) — a non-destructive refusal **before**
the worker runs.

### 1.2 Why no data-only byte can lower the gate

- `CurrVer.major/minor/rev` (`[r4+3..5]`) are **unconditionally rewritten** from immediates
  (`mov r3,#2` / `mov r6,#0` / `mov r2,#6`) on every call before the tree runs; whatever the
  caller struct held is overwritten. A data change cannot persist into the compared bytes.
- The threshold `#6` compared against `NewVer.rev` is the **immediate** of `cmp r3,#6` at
  `0x40486228`, not a loaded variable: the decision block contains no literal-pool load feeding
  the compare (full-block disassembly; the only loads are the four `ldrb [r4,#k]` above).
- `[r4,#5]` (CurrVer.rev) is **write-only inside the check**: exactly one `strb` at
  `0x404860A4`, zero `ldrb [r4,#5]` in `[0x40485F08,0x40486274)` (script census). Its only
  other sink is `str r2,[sp,#4]` feeding the `snprintf` that formats the `CurrVer` log string
  `"2.0006"`. V2 therefore changes the **displayed/logged** string, not the gate outcome
  (§1.3) — T-461's "running CurrVer (2,0,0)" is the struct/log value; functionally only V3
  matters. (No held consumer compares the two version copies — T-395 census, carried as input.)
- The `CurrVer.major == 0` shortcut (`beq` OK) would accept anything, but `[r4+3]` is likewise
  rewritten from `mov r3,#2` each call; no data byte survives to zero it.

**Correction to the task prompt's byte offsets.** The prompt gives V2 byte at APP `0x486095`
/ V3 at `0x486229`. The bytes actually changed by T-461 are the instruction **LSBs** at APP
`0x486094` (`06→00` in `0xE3A02006`) and `0x486228` (`06→00` in `0xE3530006`); the prompt's
offsets hold `0x20` (V2, would corrupt `mov r2,#6` into a different instruction) and `0x00`
(V3, a no-op). T-461's container ranges (`0x09469DB4`, `0x09469F48`) agree with the LSBs here.
Any builder must use **`0x486094` / `0x486228`** (container `0x09469DB4` / `0x09469F48`).

### 1.3 Cycle matrix truth table (tree mirrored in script; `decide(currMaj, NewMaj, NewMin, NewRev, thresh)`)

| Variant (running code) | thresh | stock cand `(2,0,6)` | mod cand `(2,0,7)` | rev-0 cand `(2,0,0)` |
|---|---|---|---|---|
| Stock tree (no edits) | 6 | **refuse** | OK | refuse |
| **M0 = V1 only** (`'6'→'7'` in candidate string) | 6 | **refuse** | OK (installs from stock) | refuse |
| **V2 only** (`mov r2,#6→#0`; displayed CurrVer `2.0000`) | 6 | **refuse** | OK | refuse |
| **V3 only** (`cmp r3,#6→#0`; displayed CurrVer stays `2.0006`) | 0 | **OK** | OK | refuse |
| V2+V3 (T-461) | 0 | **OK** | OK | refuse |

Consequences the lead should put to the owner verbatim:

- **M0 (V1-only, the only pure-data variant) installs from stock but can never revert**: after
  running the mod, `CurrVer` is still code-constant `(2,0,6)` and stock `(2,0,6)` fails
  `6 > 6`. Revert would need UART rescue / another route — exactly what Req 2 forbids.
- **V2 alone does nothing to the gate** (threshold is the immediate at `0x40486228`; `[r4+5]`
  is never compared). T-461's narrative needed V3 for the gate; V2 only relabels the log string.
- **V3 alone is sufficient — and makes V1 unnecessary**: with `cmp r3,#0`, even an *unbumped*
  stock candidate passes (`6 > 0`). But V3 is a code edit, so it still violates Req 3 zero-code-edit.

### 1.4 Caller census and bypass search (bounded)

Full-slice aligned-word census (own decoder; cross-checked vs `xhalf` and the persisted index):

| Target | Direct `BL`/`BLX-imm` callers (whole APP) | Literal-pool refs | Raw aligned words | Raw unaligned extra | MOVW/MOVT pairs (≤4-insn window) |
|---|---|---|---|---|---|
| worker `0x40485D00` | `0x40486BE0`, `0x404990E0` | 0 | 0 | 0 | 0 |
| `SetupMenuVersionUpCheck` `0x40485F08` | `0x40486B8C`, `0x40498ED0`, `0x40499048` | 0 | 0 | 0 | 0 |
| `SkipFWCheck` `0x404862C8` | `0x40498E78` only | 0 | 0 | 0 | 0 |
| builder `0x405ADE18` | `0x40485E70` (worker tail), `0x405AEE14`, `0x405AEE40` (post-confirm) | 0 | 0 | 0 | 0 |
| engine `0x405EFDDC` | **0 direct** (entered by `blx r3` @`0x405F99F8`, `r3` from pool `0x405F9AF8`) | 2 | 2 (same pool slots) | 0 | 0 |

Gating verified at each site: `FUN_404869CC` — `subs r4,r0,#0; beq 0x40486BC8` (@`0x40486B90/94`)
falls through to the Fail drawer (`bl 0x4058F254`) with **no worker** on nonzero; worker `bl`
only on the `beq` path (`0x40486BE0`). `SetupMenuVersionUpHandler` — state 1 calls
`SkipFWCheck` (`0x40498E78`, does not replace the full check), then the full check
(`0x40498ED0`); `cmp r6,#0; bne` (@`0x40498F5C/60`) diverts nonzero to message `0xF6000032`;
state 2 is set only at `0x40498F74` after check 1 returns 0; check 2 (`0x40499048`) gates state 3
(`0x4049906C`) identically; state 3 reaches the worker (`0x404990E0`). Worker tail:
`bl 0x405ADE18` @`0x40485E70` (inside worker `[0x40485D00,0x40485EB0)`).

**Post-confirm path (T-406).** `0x405AEE14/40` sit in `0x405AEDAC`, called from the Boot
handler confirm (`bl 0x405AEDAC` @`0x4048A64C`). This chain reaches the builder/engine
**without** re-running the check (T-406: signature is pre-check only; engine re-checks only the
additive sum `0x1FC` domain + structure). Whether the confirm message can be produced without
the check having passed was **not** closed statically: the message-name table at
`0x40E0E2E4…` (16-byte rows `{msg,msg2,idx,namePtr}`; `0xF000000F` row name `0x40B9229F`)
contains **no handler pointers**, and the raw/literal/MOVW censuses above find no pointer to
the worker/check/builder outside the sites listed. **Blind spots:** computed `BLX`-reg targets
whose register is built by arithmetic (not pool/MOVW), runtime-installed message tables, and
the unindexed ~61.5% of the slice for indirect dispatch. Statement of strength: *every direct
and pool/MOVW-addressable route to the worker/engine in the held APP passes through
`SetupMenuVersionUpCheck` returning 0, except the post-confirm chain whose entry condition
is statically UNKNOWN.* This does not rescue pure-data revert: reaching the post-confirm chain
still requires the UI to have advanced past the check, and no data-only byte was found that
advances it.

### 1.5 V1/V2/V3 stage & checksum deltas (re-summed on patched arrays)

| Site | APP offset | Container offset | VA | Stock byte → new | Summed stage | Stage-word delta | cksum1 / cksum2 delta |
|---|---|---|---|---|---|---|---|
| V1 (`FFSD_BRN` rev `'6'`) | `0x9A0` | `0x08FE46C0` | `0x400009A0` | `0x36→0x37` | **none** (`<0x20000`) | 0 | **+1** / 0 |
| V2 (`mov r2,#6` LSB) | `0x486094` | `0x09469DB4` | `0x40486094` | `0x06→0x00` | **29** band A `[0x3FFE00,0x66C000)` | `0x9677→0x9671` (−6) | 0 / −6 |
| V3 (`cmp r3,#6` LSB) | `0x486228` | `0x09469F48` | `0x40486228` | `0x06→0x00` | **29** band A | `0x9677→0x9671` (−6) | 0 / −6 |
| V2+V3 | — | — | — | — | 29 | `0x9677→0x966B` (−12) | 0 / −12 (`0x3FA3→0x3F97`) |
| V1+V2+V3 | — | — | — | — | 29 | `0x966B`; cksum1 `0x3829` | +1 / −12 |

Note for the builder: V2/V3 perturb **only stage 29** (not stage 28), so their sum effect is
cleanly attributable; a V1+V2+V3 build must update the stage-29 expected word
(`0x40000BA0`: `0x9677→0x966B`) and NAND-header checksum2 (`0x3FA3→0x3F97`) — exactly as the
6-stage builder does. **Predicted `flash_gate.py` behaviour** for V1+V2+V3 (builder-recomputed
words + `0x1FC`): `fresh` stays empty (all three stock aligned words non-zero), no
`MODEL_BASIS`/`OVERWRITTEN`/`PROTECTED` hit, stage sums match after word update → **exit 0
predicted** (necessary, not sufficient; `NOT_COVERED` items still apply). This is a prediction
from the gate's published rules, not a gate run (HOLD).

---

## 2. Q2 range model (recomputed; agrees with T-476/flash_gate)

`flash_gate.stage_ranges` counts `[6,4,3,3,3,3]` for stages `(9,11,23,28,29,32)`; stock sums
`[0x8E05,0xBDE6,0xCD8F,0xD350,0x9677,0xB757]` == table words at `0xB94`; the 22 pieces tile
`[0x20000,0xE38400)` exactly once. **Stage 9 is summed by the entry verifier `0x40000338`
(six ranges below); `thrMboot`'s stage-9 iteration has empty bands** (T-476 §range_model;
dispatch skip at `0x4000F120`). Label it "stage 9 (entry verifier)", never "`thrMboot` stage 9".

| Stage | APP byte bands `[start,end)` (sectors ×0x200) |
|---|---|
| 9 (entry verifier) ×6 | `[0x20000,0xB9800)` `[0xADA200,0xAEE000)` `[0x93DA00,0x98B200)` `[0xD5D600,0xD66400)` `[0xE37A00,0xE37C00)` `[0xE37C00,0xE38400)` |
| 11 ×4 | `[0xB9800,0xD3A00)` `[0xAEE000,0xAF2200)` `[0xD66400,0xD6CA00)` hole `[0x98B200,0xADA200)` |
| 23 ×3 | `[0xD3A00,0x1ED200)` `[0xAF2200,0xB18400)` `[0xD6CA00,0xD7AC00)` |
| **28 ×3** | `[0x1ED200,0x3FFE00)` `[0xB18400,0xB8F200)` `[0xD7AC00,0xE03C00)` |
| **29 ×3** | `[0x3FFE00,0x66C000)` `[0xB8F200,0xC20E00)` `[0xE03C00,0xE17C00)` |
| 32 ×3 | `[0x66C000,0x93DA00)` `[0xC20E00,0xD5D600)` `[0xE17C00,0xE37A00)` |

Stock `checksum1=0x3828` (`[0,0x40000)`), `checksum2=0x3FA3` (`[0x40000,APP)`) reproduced
(T-476 numeric pin; split is dynamic in the updater, `0x40000` numerically pinned).

## 3. Q2 candidates

**Method.** Extracted all NUL-terminated printable-ASCII strings (len 5–32, `0x20–0x7E`, no
`%`, containing a letter, preceding byte NUL) strictly inside stage-28 bands (1,498), stage-29
bands (1,938 with refs) and stage-9 entry ranges (671), excluding `.bss`
`[0xE37C00,0xE68880)`, `MODEL_BASIS`, `OVERWRITTEN`, table `0xB00`. For each: LDR-literal sites
(`xhalf`), aligned raw-pointer sites, and a 48-instruction forward scan for calls to proven
draw primitives. Consumer identities proven from bytes: logger `0x40004064`
(`push…; bl 0x40020050` wrapper), `memcpy 0x40008B8C`, `strlen 0x40008CAC` (word-at-a-time
NUL scan), **stubs** `0x401FECC4`/`0x401FECDC` (`mov r0,#1; bx lr` — ignore all args),
draw helper `0x405845E0` (reads string pointer from `[sp,#0x20]`, scales coords by screen
halfwords, loads `FONTENG.SFN`, forwards to primitive `0x4029F0C4` with `stm sp,{r3,r7}`).

**Rejected classes (with reasons, sampled ~60 deep-inspected):** function-name log tags
(`SetupMenu*Cb_VK_*`, `… S/E` traces → logger); resource paths (`A:\RO_RES\TXT\ENG.txt` —
this is also the proof that menu labels are external); icon-name table keys (`SPACE`,
`PROTECT`, `AF SINGLE`… at table `0x40B19EDC`, 16-byte rows — lookup keys, not display text);
IQ-parameter names (descriptor-table keys); `memcpy` targets (`Digital Camera` → `0x40008B8C`);
stub-fed strings (`Please Wait.`/`Turn off Cammera.` → `0x401FECC4` stub — **never drawn** in
this build; same trap at the second `ERROR!` site `0x40585A18` → stub, see below);
factory/test-mode screens (`Enter Test Mode`, `RTC :`, calibration drawers — not normal UI);
debug `dosd` views (T-395 warning honoured: no candidate below relies on them).

### 3.1 P1 string — `ERROR!` (stage 29) — RECOMMENDED

| Field | Value |
|---|---|
| String / VA range | `ERROR!` at VA `0x40BDBFD3`, bytes `[0x40BDBFD3,0x40BDBFDA)` (6 chars + NUL), APP `[0xBDBFD3,0xBDBFDA)`, container `[0x09BACCF3,0x09BACCF9)` |
| Band | stage **29** band B `[0xB8F200,0xC20E00)` |
| Refs | LDR-literal sites `0x40585768`, `0x40585A18` (pool slots `0x4058584C`/`0x40585B10`); no other refs |
| Consumer (site 1) | `FUN_405856DC`: `ldr r7,=ERROR!` @`0x40585768` → `bl strlen` @`0x4058577C` → `mul r0,r5,r0` (×15) + centering arithmetic → `str r7,[sp]` → `bl 0x405845E0` @`0x405857AC` (draw helper; second draw @`0x405857DC`) |
| Display-only? | **Yes (site 1).** String pointer is used only for measuring (centering) and as the draw helper's stack string argument. No parse/compare/open/format use at either site. |
| Screen / reachability | Error/warning message drawer `FUN_405856DC`, reached via warn dispatcher `FUN_405DA6F8` (copies a `0x3C` message struct; type switch `4/8/0x40/0x80` → sub-struct → drawer), itself called from `FUN_405DA76C` (`bl` @`0x405DA7CC`). Exact user trigger (which error condition) **not statically closed → PROVISIONAL**. Sibling site 2 (`0x40585A18`) feeds the stub `0x401FECC4` (compiled-out draw) — disclosed; it does not invalidate site 1. |
| Edit | index 3 `'O' (0x4F) → 'Z' (0x5A)`: `ERROR!` → **`ERRZR!`**, APP byte `0xBDBFD6`, container `0x09BACCF6`, Δ **+0x0B** |

Owner visibility: appears centred on an error-warning screen (e.g. a card/battery-class error
the warn dispatcher surfaces). The owner must confirm a normal-use trigger (e.g. power-on with
no card) before relying on it — stated plainly so the go request does not overclaim.

### 3.2 P2 second string — `Test123` (stage 28) — PROVISIONAL

| Field | Value |
|---|---|
| String / VA range | `Test123` at VA `0x40B30F83`, bytes `[0x40B30F83,0x40B30F8B)` (7 chars + NUL), APP `[0xB30F83,0xB30F8B)`, container `[0x09B14CA3,0x09B14CAB)` |
| Band | stage **28** band B `[0xB18400,0xB8F200)` |
| Refs | single LDR-literal site `0x402962DC` (`ldr r4,[pc,#0x688]`; pool VA `0x4029696C`) |
| Consumer | `FUN_40295948`: `str r4,[sp,#4]` → `bl 0x4029F0C4` @`0x40296310` and @`0x40296354` (OSD text primitive; callee forwards the pointer on stack to `0x401E82AC`). Fixed coords `(r1=0x32,r2=0x11)` / `(0x5A,0x11)`. |
| Display-only? | **Yes, as far as censused** (pointer stored as draw argument twice; no compare/parse at the site). |
| Screen / reachability | Caller `FUN_402969FC` (index strings: `bk cmd task=%x` — background-command task). Screen identity **PROVISIONAL / possibly debug-overlay**; normal-menu reachability **not proven**. Use only as the dual-stage leg, with eyes open. |
| Edit | index 0 `'T' (0x54) → 'Z' (0x5A)`: `Test123` → **`Zest123`**, APP byte `0xB30F83`, container `0x09B14CA3`, Δ **+6** |

### 3.3 Stage-9 entry-verifier leg: bounded negative (deviation from requested P2 shape)

The requested P2 was stage-9-entry + stage-28. **No stage-9-entry string qualified**: the
extended draw-helper census (helpers `0x405845E0`/`0x4029F0C4`/`0x4029DB6C`/`0x401FB4D0`,
64-instruction window) over **all** stage-9-entry candidates returned **zero** display hits;
spot consumers confirm the class (e.g. `Fail to poweroff Linux!` @`0x40ADBB7C` → logger
`0x40004064` @`0x4000820C`). Stage-9-entry strings are boot/kernel log text. Blind spots:
draw via raw tables with computed indices, or via primitives outside the censused set, would
not be caught. **P2 below therefore pairs stage 28 + stage 29 (two independent `thrMboot`
verifiers) instead of entry-verifier + `thrMboot`** — flagged as a deviation for the lead/owner,
not silently substituted. If the entry-verifier leg is mandatory, it needs a different string
class (e.g. a boot-logo/framebuffer string) that this pass did not find; do not force one.

## 4. Recommended packages (all words re-summed on patched arrays)

| Package | Bytes changed (APP / container) | Stage words after | checksum1 / checksum2 | vs stock |
|---|---|---|---|---|
| **P1** (V1 + `ERROR!`→`ERRZR!`) | `0x9A0: 36→37`; `0xBDBFD6: 4F→5A` / `0x08FE46C0`, `0x09BACCF6` | `[0x8E05,0xBDE6,0xCD8F,0xD350,`**`0x9682`**`,0xB757]` | `0x3829 / 0x3FAE` | stage29 **+0x0B** only |
| **P2** (P1 + `Test123`→`Zest123`) | + `0xB30F83: 54→5A` / `0x09B14CA3` | `[0x8E05,0xBDE6,0xCD8F,`**`0xD356`**`,`**0x9682**`,0xB757]` | `0x3829 / 0x3FB4` | stage28 **+6**, stage29 **+0x0B** |

Without V1, P1/P2 checksum1 stays `0x3828` (checksum2 as above). Both packages: changed aligned
words are stock-non-zero (`fresh` stays empty), outside `MODEL_BASIS`/`OVERWRITTEN`/`PROTECTED`,
outside `.bss`; lengths unchanged; no NUL/`%`/non-ASCII introduced. **Predicted `flash_gate.py`
exit 0** for a builder that recomputes the stage-28/29 expected words (`0x40000BA0`/`0x40000BA4`),
`+0x42/+0x44`, and `0x1FC` — prediction only (no gate run under HOLD; `NOT_COVERED` still applies,
in particular signature acceptance and whether `ERROR!`'s screen is reachable in normal use).

**Trade-off for the owner (Q1 consequence).** A P1/P2 proving flash that includes V1 installs
from stock but **cannot revert via the menu** (M0 row). Pure-data revert is impossible; the
revertable variants (V3-bearing) are code edits. The lead must put this choice explicitly:
**(A)** accept a non-menu-revertable proving flash (recovery via the separately-gated routes),
or **(B)** authorise the 1-byte code edit V3 (`0x486228`) knowing it also makes V1 unnecessary
and perturbs only stage 29 (−6). There is no (C) within Req 2 + Req 3 as written.

## 5. Verdict summary

| Question | Answer | Grade |
|---|---|---|
| Q1 pure-data (zero-code-edit) menu revert to stock 2.00 | **NO — refuted** (M0 refuses; V2-only refuses; only V3 flips) | CONFIRMED (bounded paths); bypass-absence PROVISIONAL |
| Q2 P1 display string in summed stage | `ERROR!`→`ERRZR!`, stage 29 (draw CONFIRMED; trigger PROVISIONAL) | CONFIRMED display / PROVISIONAL reachability |
| Q2 P2 dual-stage | stage28 `Test123`→`Zest123` + stage29 `ERROR!` (stage-9-entry leg: bounded negative) | CONFIRMED display / PROVISIONAL screen identity |

**Single best next experiment:** have the owner (Tier 0, no camera action beyond normal use)
confirm a trigger that surfaces the warn drawer (`FUN_405856DC`) — e.g. note which error
screen follows power-on without a card — so `ERROR!` reachability can be graded CONFIRMED
before any Tier-3 go. In parallel, the lead decides (A)/(B) above; if (B), the validator must
freshly verify the V3 byte at `0x486228` (LSB — not the prompt's `0x486229`) before any build.

*Offline, read-only. No Linear write. The lead owns canonical grades and the Linear record.*
