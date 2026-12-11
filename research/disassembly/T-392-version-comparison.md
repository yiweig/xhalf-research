# T-392 — The version-up menu's version comparison (the T-119 Q10 gap)

**Task:** T-392 (Linear `XHF-628`), team XHF. **Date:** 2026-12-11.
**Role:** subagent, bounded version-comparison search. **Mode:** static, offline,
read-only. No camera, USB, live round, execution, extraction, build, flash, or
Linear/Notion write. No firmware byte was executed or written.

**Outputs (this task only):** this report and
`scripts/disassembly/t392_version_check.py` (SHA-256
`6cfd5866f8b2bb750dce26eac1a963e9208a48b7ebc58ef1e48384182b5e9ae7`).
**Run:** `python3 -I -B scripts/disassembly/t392_version_check.py` → **88 checks,
0 failed, exit 0**; two consecutive runs produce byte-identical stdout
(SHA-256 `bc46f20082e91f45143f9cde520c7fe38a7d10fd9235a9f534c77fd6e93f825f`).
The check count is not the evidence; §3–§7 map each check to the claim it supports
and §9 lists what the suite does not cover.

---

## 0. Verdict (short)

| Question | Answer | Grade |
|---|---|---|
| **1. What comparison does the version-up handler perform?** | A **numeric lexicographic** comparison in `FUN_40485f08`, self-named **`SetupMenuVersionUpCheck`** (`0x40485F08`, log string `0x40BA8822`). It parses the candidate container's version (`NewVer`) and compares it against a **hard-coded current version `2.00.06`** (`CurrVer`). Not a string compare; no compare in the OSD view block the prior census named. | **CONFIRMED** |
| **2. Does same-version (2.00 == 2.00) pass?** | **No.** `NewVer = 2.00.06` falls into the `OlderVer` branch (`0x4048622C` → `0x4048624C`, return 1 → `0x40486268`). Both install callers treat a nonzero return as “do not flash”. | **CONFIRMED** for the held APP |
| **3. Where do the operands come from?** | `NewVer` = the container's `FFSD_BRN:` block (header word `0x1C` → FW1 `0x8FE3D20`; version `v2.0x00.0x06` at `+0x984`, parsed by `FUN_405ae6e4`/`FUN_405ae02c`). `CurrVer` = the running APP's own build constant `2,0,6`, matching the APP's embedded `FFSD_BRN` at VA `0x40000984`. No flash/config version read is involved; no capture in `research/captures/` holds a separate stored-version record. | **CONFIRMED** bytes; running-build premise **PROVISIONAL** |
| **4. Offer vs install gate** | The **offer display** (`0x4048A2F0`, message `0xF6000031`) calls the verifier, tests status `== 2` and the card flag, and prints “Update to FW Ver… / Press [PLAY]”; it performs **no version comparison**. The **install gate** is `SetupMenuVersionUpCheck`; the engine itself (UPD / APP card ISP) has no version check (T-119). So the owner's “see the offer, back out” hand check does **not** exercise the version comparison. | **CONFIRMED** (display); engine **T-119** |

**Graded answer: `SAME-VERSION-REFUSES`** — the version-up *install* gate refuses an
equal version (`2.00.06 == 2.00.06`). The *display* still offers the update, so the
offer alone is not a verdict. Condition: the camera runs the held stock 2.00.06 APP
(the held `FPUPDATE.DAT`'s APP is 2.00.06; see §2/§7).

**One-line correction to the prior census:** the named region (view `0x0e` block
`0x4066D720` / view `0x10` block `0x4066D750`) is the debug `dosd` OSD-command view
family; it formats fixed local bytes `1,1,1,2` and contains **no** version
comparison. The comparison is at `0x40485F08`, which T-119's window
`[0x4048A3E0,0x4048A520)` also did not cover.

---

## 1. Inputs, provenance, tools

| label | path | size | SHA-256 |
|---|---|---:|---|
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 = `0xE38400` | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| INDEX | `research/tooling/firmware-2.00-app-index.json` | — | `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` |
| UPD ref | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |

`f` = slice offset. Working mapping **VA = 0x40000000 + f** (PROVISIONAL, inherited);
the APP slice base is container offset `0x8FE3D20` = container header word `0x1C`
(T-339/F117). All ranges are **end-exclusive**. Tools: Python 3.14.6; Capstone 5.0.7
for orientation; the shared `scripts/analysis/xhalf.py` for the hash-pinned slice,
A32 field decoders and branch-target recomputation. The check script recomputes every
quoted branch target a second time with its own `imm24` sign-extension and asserts
the two agree (`own_branch_target` vs `xhalf.branch_target`). No GPT/LLM output is
used as evidence.

**Prior record used as input, not re-derived:** T-119 `research/disassembly/T-119-official-update-authentication.md`
(update-path engine, Q10 “version downgrade rejected → INCONCLUSIVE”), T-316/T-318
(update flow ordering), T-339/F117 (container part map), T-377 (the C34 view census
that named this region).

---

## 2. What the named region actually is (and is not)

The T-377 census named “view `0x0e`, block `0x4066D720`, with the
`SetupMenuVerUp*Drawer` family (BL `0x4066D7E4`/`0x4066D7F8`)”. The bytes say:

* `0x4066C8C0`: `cmp r5,#0xe`; `0x4066C8C4`: `beq 0x4066D720` — view `0x0e`
  enters a **six-instruction block** (`0x4066D720–0x4066D73C`):
  `mov r0,#0x14; bl 0x401FF9D4; mov r1,#0; ldrb r0,[r4,#0xc]; mov r2,r1;
  bl 0x4022C11C; bl 0x401FD800; b 0x406714E0`. **No compare, no version.**
* `0x4066C960`: `cmp r5,#0x10`; `0x4066C968`: `b 0x4066D750` — the
  `SetupMenuVerUp*` drawers are in the **view `0x10`** block, not view `0x0e`.
  `0x4066D750` `memset`s a local struct, writes fixed bytes
  `[r5+3]=1, [r5+4]=1, [r5+7]=1, [r5+8]=2` (`0x4066D764–0x4066D77C`), then
  sub-dispatches on `[r4+8]` ∈ {0..5} (`0x4066D788–0x4066D790`, table at
  `0x4066D798`) to the six drawers:
  `0x4066D7BC → Init`, `0x4066D7D0 → VerMsg`, `0x4066D7E4 → PowerMsg`,
  `0x4066D7F8 → Process`, `0x4066D808 → ProcessCB`, `0x4066D81C → Done`.
* The **VerMsg** drawer (`0x4058E69C`) formats the fixed context bytes with
  `": %X.%02X -> %X.%02X"` (`0x40BDD503`); the **Init** drawer (`0x4058E380`)
  formats `": %X.%02X"` (`0x40BDD4E2`). They *display* the local bytes
  `(1,1,1,2)`; they do not read the file or the device version and do not compare.

`FUN_4066c888` (the dispatcher) is the debug `dosd` (“osd command”) handler (T-159/
T-356b: debug table entry 72, `0x40E17E24 → 0x4066C888`). The real update UI is
message-driven (`0x4048A2F0`, `0x404869CC`, `0x40498A40`); the drawers are shared.
**Conclusion (CONFIRMED bytes): the named region is not where the version decision is
made.** The version comparison is in `FUN_40485f08`, below.

---

## 3. The comparison: `SetupMenuVersionUpCheck` (`0x40485F08`)

`FUN_40485f08` (indexed extent `[0x40485F08, 0x40486274)`) logs its own name
`"SetupMenuVersionUpCheck"` (`0x40BA8822`) and the line
`"Nat:%u, CurrVer:%s, NewVer:%s, Ver:0x%X"` (`0x40BABEF2`). It runs environment
pre-checks (high temperature, battery, card, file existence, project/model), then:

### 3.1 Operand A — `CurrVer`, hard-coded `2.00.06`

```
0x40486090  E3A03002  mov r3,#2
0x40486094  E3A02006  mov r2,#6
0x40486098  E3A06000  mov r6,#0
0x4048609C  E284700B  add r7,r4,#0xb
0x404860A0  E5C43003  strb r3,[r4,#3]     ; CurrVer.major = 2
0x404860A4  E5C42005  strb r2,[r4,#5]     ; CurrVer.rev   = 6
0x404860A8  E58D2004  str r2,[sp,#4]
0x404860AC  E5C46004  strb r6,[r4,#4]     ; CurrVer.minor = 0
0x404860B0  E58D6000  str r6,[sp]
0x404860B4..0x404860C0  snprintf(r4+0xb, 8, "%X.%02X%02X", 2, 0, 6)  ; "2.0006"
```

`r4` is the caller's version/state struct; `[r4+3..+5]` are `CurrVer` and are
formatted into `r4+0xb` for the log. There is no load from flash/config; the value
is an immediate in the running APP.

### 3.2 Operand B — `NewVer`, parsed from the candidate container

`0x40486104–0x40486114` calls `FUN_405ae6e4(path, &sp+0xc, &sp+0xd, &sp+0xe,
&sp+0xf)`. That parser (entry `0x405AE6E4`; the same code is duplicated inside
`FUN_405ae02c`/`0x405AE260`) opens `H:\FW_TEMP.DAT`, reads the first `0x20` header
bytes, takes **header word `0x1C`** as the seek offset (`0x405AE0E8–0x405AE170`),
reads `0x1EFF` bytes, scans for `"FFSD_BRN:"`, copies the 7-byte project code and
compares it to `"KC36D10"` (`0x40BE109D`), then parses the version with
`"v%X.0x%X.0x%X"` (`0x40BE10A5`) — or, in the `FUN_405ae6e4` nibble path:

| site | word | instruction | role |
|---|---|---|---|
| `0x405AEA24` | `E5D43002` | `ldrb r3,[r4,#2]` | major nibble |
| `0x405AEA3C` | `E5D41006` | `ldrb r1,[r4,#6]` | minor hi |
| `0x405AEA88` | `E5D41007` | `ldrb r1,[r4,#7]` | minor lo |
| `0x405AEAE8` | `E5D4100B` | `ldrb r1,[r4,#0xb]` | rev hi |
| `0x405AEB24` | `E5D4200C` | `ldrb r2,[r4,#0xc]` | rev lo |

The parsed bytes are stored back into the same struct at `[r4+7]=major`,
`[r4+8]=minor`, `[r4+9]=rev` (`0x40486134–0x40486140`) and formatted into
`r4+0x13` as `NewVer` (`0x40486144–0x40486150`). The parser also writes the
version words into the globals `0x413E1440/44/48` (`0x405AEA38`, `0x405AEAD0`,
`0x405AEB60`); the display getters `0x405AE370/380/390` read exactly those.

### 3.3 The branch tree (all words asserted)

```
0x404861F8  E5D43003  ldrb r3,[r4,#3]    ; CurrVer.major
0x404861FC  E3530000  cmp  r3,#0
0x40486200  0A00000A  beq  0x40486230    ; CurrVer.major==0 -> OK
0x40486204  E5D43007  ldrb r3,[r4,#7]    ; NewVer.major
0x40486208  E3530001  cmp  r3,#1
0x4048620C  9A00000E  bls  0x4048624C    ; NewVer.major <= 1 -> OlderVer
0x40486210  E3530002  cmp  r3,#2
0x40486214  1A000005  bne  0x40486230    ; NewVer.major != 2 -> OK
0x40486218  E5D43008  ldrb r3,[r4,#8]    ; NewVer.minor
0x4048621C  E3530000  cmp  r3,#0
0x40486220  1A000002  bne  0x40486230    ; NewVer.minor != 0 -> OK
0x40486224  E5D43009  ldrb r3,[r4,#9]    ; NewVer.rev
0x40486228  E3530006  cmp  r3,#6
0x4048622C  9A000006  bls  0x4048624C    ; NewVer.rev <= 6 -> OlderVer
0x40486230  ...                          ; OK path
0x40486244  E3A00000  mov  r0,#0        ; return 0 = OK
0x4048624C  E3A02005  mov  r2,#5
0x40486250  E3A03008  mov  r3,#8
0x40486254  ... 0x40BABFA3               ; label "...eErr:%d(OlderVer), eStage:%d"
0x40486268  E3A00001  mov  r0,#1        ; return 1 = OlderVer
```

The OK label is `0x40BABF6D` (`"...eErr:%d(OK), eStage:%d"`); the OlderVer label
is `0x40BABFA3`. The four conditional targets were recomputed independently
(`0x40486200→0x40486230`, `0x4048620C→0x4048624C`, `0x40486214→0x40486230`,
`0x40486220→0x40486230`, `0x4048622C→0x4048624C`).

**Semantics:** the check accepts only a version **strictly greater than
`2.00.06`**; everything `<= 2.00.06` (including the equal 2.00.06) is `OlderVer`.

---

## 4. Does same-version pass? No — and both install callers agree

The check has three call sites (raw branch census over the whole APP):

| caller | function | flags | effect of return 0 (OK) | effect of nonzero (OlderVer) |
|---|---|---|---|---|
| `0x40486B8C` | `FUN_404869CC` (UI handler) | `0x2b` | Process drawer + `bl 0x40485D00` worker at `0x40486BE0` | Fail drawer `0x4058F254`, **no worker** |
| `0x40498ED0` | `SetupMenuVersionUpHandler` (state 1) | `0x2f` | `[r4+1]=2` (`0x40498F74`), proceed | `bne 0x40498F8C` → message `0xF6000032` (`0x404990A0`), no state 2/3 |
| `0x40499048` | `SetupMenuVersionUpHandler` (state 2) | `0x2f` | `[r4+1]=3` (`0x4049906C`), then state 3 → worker | `bne 0x40499094` → message `0xF6000032` |

Exact gate words:

```
0x40486B90  E2504000  subs r4,r0,#0     ; FUN_404869CC
0x40486B94  0A00000B  beq  0x40486BC8    ; 0 -> Process + worker
0x40486BE0  EBFFFC46  bl   0x40485D00    ; the flash worker

0x40498F5C  E3560000  cmp  r6,#0         ; state machine state 1
0x40498F60  1A000009  bne  0x40498F8C    ; nonzero -> non-flash branch
0x404990A0  E59F0268  ldr  r0,=0xF6000032 ; OlderVer message
```

State 3 (`0x404990A8`) sets state 4 (`0x404990C0`) and calls the worker at
`0x404990E0`; state 2 is set only at `0x40498F74` (after check 1) and state 3 only
at `0x4049906C` (after check 2). So **both checks must return 0 before the worker
runs**; an equal version returns 1 at the first check.

The worker `0x40485D00` tails to the card-ISP entry `0x405ADE18`
(`0x40485E70`) → the APP CardUpdate engine `0x405EFDDC` (T-318). The engine itself
performs no version comparison (T-119 §6 / Q10: bounded negative over
`[0x5AE02C,0x5AE30C)` and `[0x4048A3E0,0x4048A520)`; the engine's gates are magic,
additive sum, storage type and size). **Therefore the version gate is the menu/state
machine's `SetupMenuVersionUpCheck`, not the engine.**

A deliberate sibling confirms the check is not accidental: `FUN_404862C8` logs
`"SetupMenuVersionUpCheck_SkipFWCheck"`, performs the same environment checks, and
**omits** the version parse/compare (returns 0 after the file check at
`0x40486410–0x40486424`). The state machine calls it first (`0x40498E78`, flags
`0xf`), then the full check (`0x40498ED0`, flags `0x2f`).

---

## 5. The offer display is not the install gate

The “Update to FW Ver.X.XX / Press [PLAY]” screen is handled by `0x4048A2F0`
(handle for message `0xF6000031`; inside the multi-range `FUN_404db31c` record):

```
0x4048A434  EB048EFC  bl   0x405AE02C       ; container verifier
0x4048A438  E59F2268  ldr  r2,=0x40E65950
0x4048A43C..0x4048A440  ldrb r3,[r2,r3]     ; [+0x101F] = SD-card/present flag
0x4048A444  E3530000  cmp  r3,#0
0x4048A448  0A00003A  beq  0x4048A538       ; no card -> failure screen
0x4048A44C  E3500002  cmp  r0,#2            ; verifier status 2 = project match + version parsed
0x4048A450  1A000038  bne  0x4048A538       ; project mismatch -> failure screen
0x4048A454..0x4048A464  bl 0x405AE370/380/390  ; getters -> the parsed container version
0x4048A474  ldr r0,=0x40BAC19E "Update to FW Ver.%x.%02x%02x"
0x4048A4B0  ldr r1,=0x40BAC1BB "Press [PLAY] to start"
```

No version comparison appears in `[0x4048A3E0,0x4048A520)`. The verifier
`0x405AE02C` opens `H:\FW_TEMP.DAT`, reads the first `0x20` bytes, uses **header
word `0x1C`** as the seek offset, reads `0x1EFF` bytes, finds `FFSD_BRN:`, checks
`KC36D10`, parses `v%X.0x%X.0x%X` into `0x413E1440/44/48`, and returns 2 on
success (`0x405AE240–0x405AE28C`). A same-version container still returns 2, so the
**display** would still be offered.

**Consequence for the owner's hand check:** “see the offer, back out” reads only the
display path. It does not run `SetupMenuVersionUpCheck`. The refusal appears at the
install step (on PLAY / when the state machine runs), not at the offer.

> **Ordering caveat (UNKNOWN).** The only literal sender of message `0xF6000031` is
> `FUN_4048A278` (`0x4048A2C0`), which has **no direct** `B`/`BL`/`BLX(imm)` caller
> and no raw/literal pointer in the APP. Whether the production UI sends the offer
> **before** or **after** the check is therefore not fixed by the held bytes. Either
> way the install is refused; the difference is only what the owner's hand check
> sees. This is the biggest blind spot (§9).

---

## 6. Which header word is the “version”? (F117 map)

The `0x200`-byte container header (`[0x000,0x200)`) has **no release-version field**
(T-339/F117: magic, content length `0x10`, HDR/APP/rawC/DRAM offsets
`0x14/0x18/0x1C/0x20/0x24/0x28`, and the `0x1FC` correction word). The version the
updater compares is inside the FW1 structure that header word **`0x1C`** points to:

* 2.00 header `0x1C = 0x8FE3D20` = the APP slice base (verified read-only on
  `firmware/original/2.00/FPUPDATE.DAT`; same as T-339).
* `0x1EFF` bytes are read from `0x8FE3D20`; `FFSD_BRN:` sits at `+0x984`
  (container `0x8FE46A4` = APP VA `0x40000984`, inside the held slice).
* The block is `FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0`; the version string
  starts at container `0x8FE46B5` / VA `0x40000995`.
* `FUN_405ae6e4`/`FUN_405ae02c` parse it to `(major, minor, rev) = (2, 0, 6)`.

So the “container's version field” is **not** a header word; it is the
`FFSD_BRN:` signature block reached through header word `0x1C`. The same block is
part of the FW1/APP region the updater writes, so the installed APP carries its own
version string.

---

## 7. Same-version result and what it implies

For the held stock 2.00 container and the held stock 2.00 APP:

* `CurrVer` (running APP constant) = `2.00.06`.
* `NewVer` (candidate container `FFSD_BRN`) = `2.00.06`.
* Comparison: `NewVer.major == 2`, `minor == 0`, `rev == 6 <= 6`
  → `0x4048622C bls 0x4048624C` → **OlderVer, return 1**.
* `FUN_404869CC`: `0x40486B94 beq` not taken → Fail drawer, no worker.
* State machine: `0x40498F60 bne` taken → message `0xF6000032`, no
  state 2/3, no worker.

**Thus `SAME-VERSION-REFUSES` at the install gate.** The offer display may still
show “Update to FW Ver.2.0006 / Press [PLAY]”, because it does not compare.

**Implications for the flash plan (stated as implications, not as a safe-mod or
recovery claim):**

1. The planned modified-2.00-over-stock-2.00 install (T-377/T-388) keeps the
   `FFSD_BRN` string `v2.0x00.0x06` (T-388's diff is exactly
   `[0x1FC,0x1FE)` + `[0x9BC0A94,0x9BC0A96)`), so the menu install gate would
   return `OlderVer` and not call the worker.
2. A revert (stock 2.00.06 over the modified 2.00) faces the same gate if the
   modified APP's code constant remains `2,0,6` (it does, unless the check
   function is edited). Bumping only the `FFSD_BRN` string to pass the first
   install does **not** fix the revert: the modified APP's `CurrVer` constant is
   still `2.00.06`, so the stock 2.00.06 revert would be `OlderVer`.
3. A route that reaches the card-ISP/engine without `SetupMenuVersionUpCheck`
   (console `.brn`, memory/IPC, or another UI path) is not covered by the menu
   gate; T-119's engine has no version check. Those routes are out of this task's
   scope and carry their own risk/approval class. **Do not treat this report as
   authorising any flash.**

---

## 8. Evidence matrix (claim → primary evidence)

| ID | Claim | Evidence (site / word / instruction) | Grade |
|---|---|---|---|
| T392-C1 | Slice identity matches the pinned 2.00 APP | recomputed size/SHA (§1), `I1/I2` | CONFIRMED |
| T392-C2 | The named view `0x0e`/`0x10` block has no version compare; its context version bytes are local constants `1,1,1,2` | `0x4066C8C0/C4`, `0x4066C960/68`, `0x4066D764–0x4066D77C`, drawers' format strings | CONFIRMED |
| T392-C3 | The version comparison is `FUN_40485f08` (`SetupMenuVersionUpCheck`) | entry string `0x40BA8822`, log `0x40BABEF2`, extent `[0x40485F08,0x40486274)` | CONFIRMED |
| T392-C4 | `CurrVer = 2.00.06` is a hard-coded running-APP constant | `0x40486090–0x404860AC`, `snprintf 0x404860C0` | CONFIRMED bytes |
| T392-C5 | `NewVer` is parsed from the container `FFSD_BRN:` block via header word `0x1C` | `0x405AE0E8–0x405AE170`, `0x405AEA24–0x405AEB24`, `0x8FE3D20+0x984` | CONFIRMED |
| T392-C6 | Equal/older version takes the `OlderVer` branch and returns 1 | `0x40486204–0x4048622C`, `0x40486244`, `0x40486268`, `0x40BABFA3` | CONFIRMED |
| T392-C7 | Both install callers refuse a nonzero return (no worker) | `0x40486B94`, `0x40498F60`, `0x40499060`; worker `0x40485D00` only on 0 | CONFIRMED |
| T392-C8 | The offer display does not compare versions | `0x4048A434/44C/450`, strings `0x40BAC19E/1BB` | CONFIRMED |
| T392-C9 | The engine itself has no version check | T-119 §6/Q10, bounded windows; worker→card-ISP→engine `0x405EFDDC` | cited (T-119) |
| T392-C10 | Same-version (2.00.06) is refused at the install gate | C4–C7 + the emulated decision `D9(2,0,6)=1` | CONFIRMED for the held APP |

Proposed canonical wording (for the lead; nothing promoted here):

> The 2.00 APP's version-up **install gate** (`SetupMenuVersionUpCheck`, `0x40485F08`)
> compares the candidate container's parsed `FFSD_BRN` version against the running
> APP's hard-coded current version `2.00.06`. A version `<= 2.00.06` takes the
> `OlderVer` branch and does not call the flash worker. The `Update to FW Ver… /
> Press [PLAY]` **offer** is drawn by a separate handler that checks project/parse
> status and the SD-card flag only. The UPD/APP engine has no version check (T-119).
> **Same-version installs are refused by the menu gate.**

---

## 9. Bounded negatives, blind spots, and what the suite does not cover

| Negative / unknown | Exact scope | Blind spots |
|---|---|---|
| No version compare in the named OSD view block | views `0x0e` (`0x4066D720`) and `0x10` (`0x4066D750`) + the six drawers | the debug `dosd` dispatcher is 3000 instructions; only the named blocks were read |
| No version compare in the offer display | `[0x4048A3E0,0x4048A520)` | the message sender `FUN_4048A278` has no direct caller; the offer-vs-check ordering is **UNKNOWN** |
| The engine has no version check | T-119's windows, not re-derived here | other card-ISP callers `0x405AEE14`/`0x405AEE40`; computed/indirect engine entry; other boot stages |
| Only the parser/getters touch the version globals | lexical `LDR`-literal census over the whole APP (10 sites) | `MOVW/MOVT`, `add`-computed, register-indirect and runtime-installed readers; the 61.5 % of APP outside the index |
| `CurrVer` is the running APP's version | the held APP's embedded `FFSD_BRN` is 2.00.06 | the *camera's installed* APP is not read here; if it is an earlier 2.00 build, the same file could be newer and pass |
| The state machine is the menu's install path | `SetupMenuVersionUpHandler` name string `0x40BA9596`; T-316/T-318 flow | the exact key→message routing (PLAY → state machine) is UI behaviour and was not re-derived; the offer sender is indirect |

**The single biggest blind spot:** the UI message routing that orders the offer
display (`0xF6000031`, sender `FUN_4048A278` with no direct caller) against the
state-machine version check. It decides whether the owner's offer-only hand check
can see the refusal, but it does **not** change the install-gate result: both the
state machine and `FUN_404869CC` call `SetupMenuVersionUpCheck` before the worker.

**What the 87-check suite does not cover:** it asserts specific words/branches and
an emulated decision, not the absence of every version check in the 165 MB
container; it does not execute the APP; it does not resolve the UI routing, the
engine driver targets, or the camera's actual installed build.

---

## 10. Reproduction

```sh
python3 -I -B scripts/disassembly/t392_version_check.py     # 88 checks, 0 failed, exit 0

# orientation only (Capstone), not part of the check suite:
python3 - <<'PY'
import sys; sys.path.insert(0,'scripts/analysis')
import xhalf
from capstone import *
app=xhalf.load_slice('app'); md=Cs(CS_ARCH_ARM,CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)
for va0,va1 in [(0x40486088,0x404860C4),(0x404861F0,0x40486270),
                (0x4048A430,0x4048A4B8),(0x4066D720,0x4066D740),(0x4066D750,0x4066D830)]:
    print('--- 0x%X'%va0)
    for i in md.disasm(app.read(app.va_to_off(va0),va1-va0),va0):
        print('0x%08X: %-8s %s'%(i.address,i.mnemonic,i.op_str))
PY
```

Observed excerpt:

```
PASS C2.curr_version_value                           :: (2, 0, 6)
PASS D2.branch_target@0x4048620C                     :: own=0x4048624C lib=0x4048624C expect=0x4048624C
PASS D9.decide(2,0,6)                                :: OlderVer
PASS E2.caller_beq_target                           :: return 0 -> Process+worker
PASS E4.state_bne_target                            :: return != 0 -> non-flash branch
PASS G1.version_global_refs_scoped                  :: 10 sites, ...
88 checks, 0 failed
```

No firmware was executed, extracted or written; the original and extracted files
were opened read-only. No Linear/Notion record, ledger, or other agent's report/
script was modified.

---

## 11. Handoff

* **Report:** this file.
* **Script:** `scripts/disassembly/t392_version_check.py` (SHA-256 `6cfd5866…9ae7`;
  88/0, deterministic stdout `bc46f200…825f`).
* **Graded answer in one sentence:** `SAME-VERSION-REFUSES` — the version-up
  *install* gate (`SetupMenuVersionUpCheck`, `0x40485F08`) treats an equal
  `2.00.06 == 2.00.06` as `OlderVer` and does not call the flash worker, while the
  offer *display* (which does not compare versions) can still be shown.
* **Biggest blind spot:** the UI routing that orders the offer display against the
  check (the `0xF6000031` sender has no direct caller); it affects what the owner’s
  offer-only hand check can see, not the install-gate result.
* **Next smallest experiment:** statically resolve the `0xF6000031` sender/registration
  (or, if the lead wants an on-camera check, verify that pressing PLAY on a
  same-version file reaches the `OlderVer` screen rather than the process screen — a
  read-only observation, no flash, under the existing approval gates).
