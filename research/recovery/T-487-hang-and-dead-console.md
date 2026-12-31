# T-487 — thrMboot `b .` hang state + DEAD> console command table/reachability

Linear: XHF-739 (`T-487`, team `XHF`). Offline, read-only static analysis of the
hash-pinned 2.00 APP/UPD slices only. No camera, USB, PTP, SD or flash action was
performed or is proposed here. This report verifies the T-465/T-467/T-483 claims
it relies on from primary slice bytes rather than repeating them.

## What was NOT emulated or tested

- **No emulation and no execution** of any firmware code was performed. All
  interrupt/watchdog/"at the hang" statements are static properties of the bytes
  plus explicitly-marked unknowns (ThreadX priming, cycle-level IRQ sampling).
- The persisted function index covers ~38.5% of APP bytes and records direct
  `BL`/`BLX(imm)` edges only. Every "0 callers / not reached" statement below is
  scoped to that bound plus the exact scans named; indirect calls, computed
  targets, BLX-register dispatch and registration through function pointers are
  blind spots unless stated otherwise.
- Handler classification beyond the individually inspected set rests on a
  first-0x80-bytes call indicator (it can spill into a following thunk/worker
  for very small handlers) and on command-name prefixes, which are labels, not
  proven semantics.
- Hardware register identities (notably `[0x1000003C]`) are inferred from write
  contexts only; no datasheet or live observation was used.
- Whether tier-2 command groups (below) had registered before the Dec-30 Boot1
  fault is **not** determined by this static work.

## Provenance

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| APP SHA-256 / size | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` / 14,910,464 (`0xE38400`) |
| UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` |
| UPD SHA-256 / size | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` / 666,112 (`0x0A2A00`) |
| Address formula | VA = `0x40000000 + file_offset` (provisional link base, inherited; see `scripts/analysis/xhalf.py`) |
| Checker | `scripts/disassembly/t487_hang_dead.py` (capstone 5.0.7, Python 3.14.6) |
| Reproduce | `python3 -B scripts/disassembly/t487_hang_dead.py` → exit 0, `66 passed, 0 failed` |

All ranges below are `[start, end)`, end-exclusive. Branch targets were
recomputed mechanically (`insn + 8 + (sign_extend(imm24) << 2)`) inside the
checker; literal pools were resolved from the actual `LDR Rt,[pc,#imm]` words.

## Verdict summary

| Question | Grade | One-line answer |
|---|---|---|
| Q2a hang sites & predecessors | **PASS** | Exactly two `b .` (`0xEAFFFFFE`) in `[0x4000F000,0x4000F400)`: `0x4000F290`, `0x4000F35C`; sentinel-equal path writes `[0x1000003C]=1` first, plain mismatch path does not. |
| Q2b interrupt state at hang | **PASS** (install/no-disable evidence) / **INCONCLUSIVE** (exact I/F bits) | VBAR=`0x40000000`, GIC + UART IRQ35 + tick IRQ29 installed before the hang thread is created, and no CPSR-write/`cps` exists in reset-head/thrMboot/sysAppInit/Cmd ranges; the exact I/F bits in the spinning thread depend on ThreadX priming, which bytes alone do not prove. |
| Q2c watchdog | **PASS** (mechanism) / **INCONCLUSIVE** (bkpt downstream) | HW timer ch3 (`0x10000A30`) + ThreadX "Wdg" timer petting it; fault hooks save/clear/restore ch3 ctrl; expiry callback prints `SOFTWARE WATCHDOG` then `bkpt #0`. What `bkpt` becomes on-device is unproven. |
| Q2d `[0x1000003C]` | **PASS** (census) / PROVISIONAL identity | 3 APP + 1 UPD stores, **0 loads** under precise base-tracking and 0 literal refs in both slices; always immediately after a `reboot\n` print → strong evidence for a write-only system-reset request register, not proven. |
| Q2e escape from `b .` | **INCONCLUSIVE** | No polled exit and no path from thrMboot to the console. Only async IRQ (return address is cycle-timing-dependent) or reset/watchdog can leave the loop; if IRQs are masked and ch3 is not armed, the ordinary-mismatch hang is terminal until external reset. |
| Q3a DEAD> mechanism | **PASS** | Fault handler → hook+4 `0x401EFB48`; same line loop/dispatcher/registry as normal Cmd; polled-UART getc override; prompt overwrite to `DEAD>`. |
| Q3b command table completeness | **PASS** (scoped) | 323 unique nodes via FC18 (262) + direct FB90 (61); FBCC has 0 direct `BL` callers. Scoped to direct-branch registration; indirect registration would be missed. |
| Q3c per-handler classification | **PASS** for inspected set / **INCONCLUSIVE** for all 323 | 21 handlers inspected instruction-by-instruction; automated indicators for the rest (194 parse-helper calls, 249 printf calls in first 0x80 B). |
| Q3d reachability tiers / boot order | **PASS** (static split) | 235 nodes reachable from CmdThreadEntry over direct branches; 88 only via later/other registration sites. Which tier-2 groups had run before the Dec-30 fault: UNKNOWN. |

## Q2a — The two hangs in thrMboot (`0x4000F064`)

Aligned-word census of `0xEAFFFFFE` over APP `[0x4000F000,0x4000F400)` returns
exactly `0x4000F290` and `0x4000F35C` (92 such words APP-wide). Both are tails of
the multiboot verifier thread `thrMboot` (entry pool `0x4000F450`=`0x4000F064`,
created by `0x4000F39C` with priority `0x1E`, stack `0x700`, via `0x4000C420`).

Stage-checksum path (hook table `[0x40000BC0]`, entry +0xC):

- `0x4000F250` `blx r3` (stage hook); `0x4000F254` `subs r8,r0,#0`;
  `0x4000F258` `beq 0x4000F294` (verified OK path).
- Mismatch: `0x4000F264` prints `stg%d chksum err\n` (pool `0x4000F380` →
  `0x40ADC48C`), then compares r8 against the sentinel pool `0x4000F384` =
  `0x12345678` at `0x4000F270`/`0x4000F274`.
- Sentinel **unequal**: `0x4000F278` `bne 0x4000F290` → straight into `b .`,
  **no reset write**.
- Sentinel **equal**: print `reboot\n` (pool `0x4000F388` → `0x40ADC49E`),
  `0x4000F284` `mov r2,#1`; `0x4000F288` `mov r3,#0x10000000`;
  `0x4000F28C` `str r2,[r3,#0x3c]` (`0xE583203C`), fall through to
  `0x4000F290` `b .`.

Final-checksum path is isomorphic: `0x4000F334` prints `final chksum err\n`
(pool `0x4000F398` → `0x40ADC4BB`), sentinel cmp at `0x4000F340` against the same
pool `0x4000F384`; `0x4000F344` `bne 0x4000F35C`; equal → `reboot\n` +
`[0x1000003C]=1` at `0x4000F358`, fall through to `0x4000F35C` `b .`. Hook
return 0 → `0x4000F330` `beq 0x4000F360` → pop/`b 0x4000C464` (success).

Mutant controls in the checker: sentinel+1 differs from the pool value, and
branch-imm24+1 at `0x4000F278` retargets `0x4000F290`→`0x4000F294`, so both
comparisons are genuinely being tested.

## Q2b — Vectors, CPSR, GIC, UART and tick state

**Exception vectors (APP, VA `0x40000000`).** Offsets `0x00/04/08/0C/10/14/18`
branch to `0x40000EC0` (reset), `0x40000230` (UND), `0x40000250` (SVC),
`0x40000280` (PABT), `0x400002B0` (DABT), `0x400002E4` (BKPT stub),
`0x400018A0` (IRQ) — all targets recomputed and asserted. Offset `0x1C` is an
inline FIQ stub: `sub lr,lr,#4; str r0,[sp,#0x10]; mrs r0,spsr; …; mov r1,#7`
(at `0x40000034`); `b 0x400002EC` (at `0x40000038`). (Correction to earlier
T-465 wording inherited in summaries: the `mov r1,#7` is not the first stub
instruction.)

**VBAR.** The exact word `0xEE0C3F10` (`mcr p15,0,Rt,c12,c0,0`) occurs once in
APP (`0x40000F34`, Rt built by `movw/movt` at `0x40000F2C/0x40000F30` =
`0x40000000`) and once in UPD (`0x400003B8`, value likewise `0x40000000`).
Mutant word with CRn=13 (`0xEE0D3F10`) occurs 0 times. So the in-image vector
table is the active one in both stages; no second table is installed by any
exact-encoding `MCR` in either slice. (Computed/alternate-encoding writes are
outside this exact-word scope.)

**CPSR writes on the boot-to-hang path: none found.** Capstone scans of
`[0x40000EC0,0x40000F78)` (reset head), `[0x4000F064,0x4000F360)` (thrMboot),
`[0x40003498,0x40003738)` (sysAppInit head), `[0x401EFC38,0x401EFC90)` (Cmd
thread entry) and `[0x40001E40,0x40002150)` (fault handler) find zero
`cps`/`msr cpsr_*`/`msr apsr_*` instructions. The reset head writes only banked
stack pointers (`msr sp_irq/sp_fiq/sp_abt/sp_und` at
`0x40000EE0..0x40000EEC`). The detector is proven sensitive: the same scan over
the reset callee `[0x4000148C,0x40001768)` finds exactly one hit, `cpsid if` at
`0x400016E4`, and that function returns early for CPU0
(`0x4000149C` `bne 0x400014AC` secondary path; `0x400014A8` `b 0x40001768`
CPU0 return, where MPIDR is read via `mrc p15,0,r3,c0,c0,#5` — MPIDR, not
MIDR). The UPD→APP handoff at `0x400124A4..0x400124AC` does
`mrs r3,apsr; and r3,r3,#0x7f; msr cpsr_c,r3` — clears **I only**, preserves F
and mode.

**GIC.** Reset callee `0x400017C0` (guarded by `GICC_CTLR & 1`) writes
`[0x10402000]=1` (CTLR), `[0x10402004]=0xFF` (PMR — all priorities pass), and
`0xE0E0E0E0`-family priority bytes to the GICD distributor range at
`0x10401400..`. IRQ entry `0x400018A0` reaches dispatch `0x40003CA0`, which
reads `IAR` via pool `0x40003D6C`=`0x10402000`, masks ID with `0x3FC`, indexes
BSS table pool `0x40003D70`=`0x40E38790` at `ID<<2`, and writes EOIR.
Install `0x40003D7C` stores the handler into that table and, for ID>15, sets
the ISENABLER bit at `[0x10401000 + ((id>>5)+0x40)<<2]` (store at
`0x40003DC0`); uninstall `0x40003DD4` clears via the `+0x60` word at
`0x40003E0C`.

**UART + tick are installed before thrMboot is created.** In `sysAppInit`
(`0x40003498`): `0x400034A8` calls `0x4000DFF4`, whose tail wrapper at
`0x4000C9D0` installs tick IRQ 29 (`mov r0,#0x1D` at `0x4000C9DC`, handler pool
`0x4000C9E8`=`0x4000CBE0`, tail-`b 0x40003D7C` at `0x4000C9E4`); `0x400034D0`
calls the UART wrapper `0x4000E2E8` with `r0=0, r1=0x1C200, r2=0, r3=0`. The
wrapper stores the default handler (`moveq r3,r2` at `0x4000E31C`, r2 =
`0x4000E200`) into `[ctx+0x1C]`, so the open routine `0x4002A548` sees it
nonzero and installs IRQ 35 (`0x4002A590` `mov r0,#0x23`, handler pool →
`0x4002A468`, `bl 0x40003D7C` at `0x4002A598`) and writes `0x40000` to
`[0x10000810]` at `0x4002A59C/0x4002A5A0`. Only after that does `0x4000354C`
create thrMboot, and `0x4000360C` (flag-gated) create Cmd. **Boot order in
sysAppInit is therefore: tick → UART → thrMboot thread → … → Cmd.**

**Grade rationale.** Everything needed for IRQ delivery (vectors, VBAR, GIC
enable/init, UART/tick registration) is statically installed before the hang
thread exists, and no instruction on the measured path masks interrupts.
But the exact I/F bits *inside the spinning thrMboot thread* depend on ThreadX
thread priming (initial CPSR/scheduling), which slice bytes alone do not
prove — hence PASS for the install/no-disable evidence, INCONCLUSIVE for the
bit-exact state. FIQ in particular is never explicitly unmasked in APP
(handoff preserves F); treat FIQ delivery at the hang as UNKNOWN.

## Q2c — Watchdog: HW timer channel 3 + ThreadX "Wdg"

Two cooperating mechanisms, both verified in bytes:

**HW timer HAL** (channel `n` → base `0x10000000 + (n<<4)`, ctrl `+0xA00`,
key/magic `+0xA02`, period `+0xA04`; ch3 ⇒ `0x10000A30/32/34`):

- `0x4002A200` arm: computes magic/period, `strb [.,#0xa00]` with bit0 of
  `[ctx+4]`, and IRQ-enable: `strne r3,[0x10000810]` if `[ctx+0x10]!=0` else
  `streq r3,[0x10000818]` (clear). Sole direct `BL` caller: `0x4000E0EC`
  (inside timer-start `0x4000E040`).
- `0x4002A274` period-only (`str [r0,#0xa04]`); sole caller `0x401EEE5C`.
- `0x4002A284` ctrl=1 / `0x4002A298` ctrl=0 (`mov r3,#1/#0`; `strb [r0,#0xa00]`
  at `0x4002A290`/`0x4002A2A4`).
- `0x4000E110` stop: calls `0x4002A298` (ctrl=0) then `0x4002A2E8`, clears its
  state byte in table pool `0x40E49024`.

**Software supervisor.** `0x401EF13C` creates the ThreadX timer `"Wdg"`
(name pool `0x401EF1DC` → `0x40B188F7`), expiry `0x401EEDF4` (pool
`0x401EF1D8`), via `0x4000C378` at `0x401EF190`, only when byte
`[0x40D7ABA8]!=0` (slice value 1) and `[registry+8]==0`. Default period pool
`0x003D0900` used when the requested arg ≤ `0xF423F`. It is armed from
`0x401EFD24` in the Cmd-init tail (arg from `[0x40D7ABA8+4]` = `0x3D0900`) and
from `0x401EF374`. Expiry `0x401EEDF4`: stops ch3 (`bl 0x4000E110` at
`0x401EEE00`), re-arms it via `0x4000E040(3, r4, mode, cb)` with callback
`0x401EEE6C`, then loops `{ sleep-ish 0x4000C450(r4>>11); bl 0x4002A274(3,r4) }`
(back-edge `0x401EEE60` → `0x401EEE4C`) — i.e. it pets/reloads HW ch3 while the
scheduler runs. The exact provenance of expiry arg `r4` inside wrapper
`0x4000C378` is unresolved and does not affect the petting conclusion.

**Expiry callback** `0x401EEE6C` prints
`!!!!!!!!!!!! SOFTWARE WATCHDOG !!!!!!!!!` (pool `0x401EEEA4` → `0x40B18828`),
logs via `0x400070D8("private/cmd_parse.c",0xA4)`, then tail-branches
`0x401EEEA0` → `0x40007148`, which prints its string, calls `0x40021A08`, and
ends in `bkpt #0` at `0x40007158` (`0xE1200070`). The APP BKPT vector
(offset `0x14`) targets `0x400002E4`; what BKPT does on-device from that
context is **not** proven here.

**Fault interaction.** Fault hook+0 `0x401EF108` (only if `[0x40D7ABA8]==1`)
saves `[0x10000A30]` and clears ch3 ctrl (two `#0xa30` accesses in
`[0x401EF108,0x401EF13C)`); hook+8 counterpart `0x401EEDCC` restores the saved
byte (`strbeq r2,[r3,#0xa30]`). So a fault that reaches DEAD> first silences
HW ch3 — the petting supervisor cannot fire while DEAD> is active.

## Q2d — `[0x1000003C]`: census and identity

Precise scan (imm12 LDR/STR incl. byte forms, `[Rn,#0x3C]`, last writer of Rn
within 10 insns must be `mov Rn,#0x10000000`):

- APP stores: `0x400005C8` (verifier-fail path after printing `reboot\n`),
  `0x4000F28C`, `0x4000F358` — **exactly the three `reboot\n`-adjacent sites**.
- UPD stores: `0x4000106C` (after `reboot\n` print at `0x40001054` and a
  `0x400824A4(0xBB8)` delay; falls through to the `cardISP fail` error path).
- Loads: **0 in APP, 0 in UPD**. Literal refs to `0x1000003C`: 0 in both
  slices. Aligned pool words equal to `0x1000003C`: 0 (the single unaligned
  byte-pattern hit at file offset `0xA9FBF7` is not an aligned word).
- Mutants: imm `0x30` with the same base finds 11 other stores (incl.
  `0x4030DB54`, the `rst` handler) disjoint from the `0x3C` set; base
  `0x10000004` with imm `0x3C` finds 0. The scan therefore distinguishes both
  address and base.

Correction to earlier exploratory output: an initial window-text scan reported
"reader" hits at e.g. `0x40486C50`/`0x40680BBC`; under base-tracking those are
false positives (their base registers are not set to `0x10000000`). With no
reader anywhere in either slice, `[0x1000003C]` behaves as a **write-only
action register**, and every writer prints `reboot\n` immediately before
writing `1` — strong circumstantial evidence for "system reset request".
That identity remains PROVISIONAL: no datasheet/live proof, and the
ordinary-mismatch hang path notably never writes it.

## Q2e — Can anything escape the `b .` loops?

- **Polled escape: none.** Both loops are single unconditional branches with no
  load/compare inside; thrMboot contains no path to the console, the fault
  handler, or any poll. DEAD> is unreachable *from* thrMboot by fall-through.
- **Reset write:** only on the sentinel-equal paths (Q2a/Q2d). If
  `[0x1000003C]=1` is a reset request, those two hangs terminate via HW reset
  (timing unproven). The plain mismatch paths write nothing.
- **Async IRQ:** delivery infrastructure is installed (Q2b). If an IRQ is taken
  while spinning, the return address is **cycle-timing-dependent**: sampled
  before/after the branch redirect it can resume at the loop (`0x4000F290` /
  `0x4000F35C`) or at the next instruction (`0x4000F294`, which proceeds as if
  the stage check passed; `0x4000F360`, the success exit). Static bytes cannot
  decide which; and if the thread runs with I masked, no IRQ is taken at all.
  Tick preemption (if unmasked) would additionally let the scheduler run Cmd
  and the Wdg petting loop concurrently — plausible, ThreadX-priming-dependent.
- **HW watchdog:** ch3 only fires its callback if the Wdg supervisor armed it
  (Cmd-init tail, Q2c) and petting has stopped (scheduler stalled). An early
  thrMboot hang before Cmd init likely has no armed ch3 callback at all.

**Verdict: INCONCLUSIVE.** The ordinary-mismatch `b .` with interrupts masked
and ch3 unarmed is terminal until external reset; with IRQs live, escape (or
preemption) is possible but its landing spot is timing-dependent. No static
evidence supports "DEAD> rescues a thrMboot hang" — the Dec-30 DEAD> entry was
via the *fault handler*, a different path (Q3a).

## Q3a — DEAD> mechanism (verified)

Fault handler `0x40001E40` (hook struct pool `0x40002154` = `0x40E37C00`):
hook+0x24 first (`0x40001E64` `blx`), reentrancy guard byte `+0x30`, hook+0
`0x401EF108` at `0x40001EB8`, hook+0xC/+0x10 pairs, thread-info dump
(`bl 0x40001BD4` at `0x40002128`), then at `0x4000212C` loads pool
`0x40002198` → `"\nPROGRAM DEAD, press <ENTER>\n"` (`0x40ADA48A`) and prints it
via `0x40004064`; then `0x40002134..0x40002144` loads `[hook+4]` and `blx` it,
else `0x4000214C` `b .` (`0xEAFFFFFE`); after return `0x40002148` `b 0x40002150`
(pop/return). Hook registration happens in CmdThreadEntry via `0x40001D9C`:
pools in `[0x401EFC38,0x401EFC90)` resolve to `0x401EF108` (+0), `0x401EFB48`
(+4), `0x401EEDCC` (+8 slot pair per registrar layout).

DEAD> entry `0x401EFB48` (`[0x401EFB48,0x401EFB80)`): installs polled getc
`0x40296BB8` through setter `0x4000E620` (`bl` at `0x401EFB50`), clears registry
bytes `+0x290/+0x291`, copies 8 bytes `DEAD>\0\0\0` from `0x40B18810` to the
prompt buffer (`[0x40D7ABA8+8]` = `0x40D7ABB0`) via `ldrd/strd`, drains RX
(`bl 0x40296BE4` at `0x401EFB74`), then loops `bl 0x401EFB1C / b 0x401EFB78`
(at `0x401EFB78`/`0x401EFB7C`). The loop body, line reader, tokenizer
(`0x401EF388`), dispatcher (`0x401EFACC`) and registry list are **the same
objects as normal Cmd** — only the prompt string and the getc override differ.
There is no explicit ENTER-wait/compare in `0x401EFB48`; the first `DEAD>`
prompt appears only after the first line is processed (prompt printed inside
`0x401EFB1C`), matching the Dec-30 capture (`PROGRAM DEAD…`, ENTER, blank,
`DEAD>`, ENTER, `DEAD>`; capture log lines 6178–6183).

Polled getc `0x40296BB8`: `mov r2,#0x10000000; ldrb r3,[r2,#0x911]; and #2`
(loop to `0x40296BBC`), then `ldrb r0,[r3,#0x91c]`, CR `0x0D`→LF `0x0A`
conversion, `bx lr`. It never returns −1 and writes nothing to flash. Drain
`0x40296BE4` discards pending RX bytes.

Dispatcher fallback: lookup-miss calls fallback `0x40296A60` only if
`[registry+0x2AC]!=0` (check at `0x401EFAF4` in dispatcher range). The setter
`0x401EFC70` (`str r0,[r3,#0x2ac]`) has exactly one direct caller,
`0x402958F8`, a tail-call reached with `mov r0,#1` at `0x402958F0` inside the
Cmd registration chain — so the fallback is enabled (=1) during Cmd-thread
startup. The fallback's deeper semantics were not fully resolved here.

## Q3b — Complete command enumeration (scoped)

Registration mechanisms, all walking 16-byte nodes
`{name, handler, help, next}` from a zero-name terminator:

1. **Bulk** `0x401EFC18(array)` → `0x401EFB90` → sorted insert `0x401EF1E4`:
   26 direct sites (base array at `0x401EFC40` + 25 chain wrappers reached
   from the `0x40295888` call in CmdThreadEntry).
2. **Direct** `0x401EFB90(head, array)`: 9 direct `BL` sites total, 8 outside
   FC18 (`0x402F3BD8, 0x402F3C24, 0x402FA1A8, 0x4030110C, 0x40309FEC,
   0x4030A164, 0x4030FB2C, 0x4035AA7C`).
3. **Single-node** `0x401EFBCC`: **0 direct `BL` callers** APP-wide (aligned
   branch-target scan). Indirect registration through it cannot be excluded.

Result: **323 unique nodes** (262 via FC18 + 61 via direct FB90), 322 unique
names — `attr` is registered twice with different handlers
(`0x402FAE38` via FC18 tree, `0x4030BD88` via FB90 `0x4030A164`; sorted-insert
keeps both, first match wins in lookup — which one is live depends on
registration order, unresolved here). 71 nodes share the empty help string at
`0x40B18919` (first byte `0x00`). Base array `0x40D7ABB8` (pool at
`0x401EFC60`): `help→0x401EEF08`, `ver→0x401EEEAC`, `hwver→0x401EEEDC`,
`mapExe→0x40296C08`, `mapVar→0x40296F5C`.

Full sorted name→handler list is reproducible from the checker enumeration
logic (identical walk); the report intentionally does not embed 323 rows —
the checker re-derives it deterministically. Scope statement: this census
covers static arrays reachable by direct `BL` to the three registrars.
Runtime-built nodes, pointer-table registration, or registrations from the
UPD stage are not covered (UPD was only scanned for the Q2 registers/vectors).

## Q3c — Handler classification

**Individually inspected (first-instruction evidence):**

| Command | Handler | Evidence (first insns) | Class |
|---|---|---|---|
| dump | `0x402F9E20` | `bl 0x402F9B70` with ctx ptrs `r2=ctx+4, r3=ctx+8` | memory display (worker `0x402F9B70`) |
| r | `0x402F9DE8` | `bl 0x402F9B70`, mode word 1 on stack | memory read variant |
| w | `0x402F9B40` | 12-byte thunk: `mov r3,#1; b 0x402F9948` | memory **write** (shared worker) |
| search | `0x402F9B50` | thunk `b 0x402F9948`, pool `0x4033980C` | memory search (shared worker) |
| fill | `0x402F9B60` | thunk `b 0x402F9948`, pool `0x403397CC` | memory fill (shared worker) |
| rst | `0x4030DB38` | `mov r4,#0x10000000`; RMW `[r4,#0x30]`/`[#0x34]` set bit7; prints `Set/Clr RESET TO AUDTOP!`; delay `0x4000C450(0x64)` | audio-reset toggle — **not** system reset, **not** `[0x1000003C]` |
| sramexec | `0x402F7588` | 3× parse `bl 0x4004B428`; strings `halCpuSramEngage`, `SramExec(%u,%u,%u)`; calls `0x40049008/490E4/491B4/49284`; exec-count==5 disengage | **SRAM code execution** |
| sramtask | `0x402F3B0C` | parse-or-toggle flag at `[0x4136CBF8]` | SRAM/task control (entry only) |
| ampupgrade | `0x4030114C` | `mov r0,#7; b 0x402F38F8` | upgrade worker stub (entry only) |
| uartfw | `0x4033BFB8` | file + DRAM-addr args; `str r0,[0x4138E158]` | UART firmware-load entry |
| dkerase | `0x4033BEDC` | partition strcmp `A`/`B`; dispatch `blx [r0,#0x60]` slot `0xF` at `0x4033BF94` | disk **erase** |
| fmt | `0x402FA488` | drive-ID arg, `Error drive ID...` | format entry |
| nandrw | `0x402FFDA0` | timed loop calls `0x40075D98/0x4000CD00/0x40184C64`; prints `Nand RW %s, %u ms` | NAND RW test |
| rsvwr | `0x40300A60` | args `sect index, #sect, DRAM addr` via parser | reserved-area **write** entry |
| sdfww | `0x40305508` | file arg required, optional flag via parser | SD file write entry |
| dkwr | `0x4033B540` | args `dev id, secter, addr, num` via parser | disk write entry |
| fw | `0x40351EE4` | strcmp subcommands `init`/`uninit` → mode 1/2 | fw mode switch |
| ver | `0x401EEEAC` | prints `BR-07.01.03`, `BASEFW_RELEASE_VERSION: %s\n\n` | read-only info |
| hwver | `0x401EEEDC` | `bl 0x40020D28(0x2000)` then print helpers | read-only info (entry) |
| mapExe | `0x40296C08` | argc check, stack frame sizing | memory-map print (entry) |
| help | `0x401EEF08` | walks `[registry+4]`, strcmp per node | read-only |

Shared worker `0x402F9948` dispatches on the first argument byte
(`sub #0x62`, range `0x15`, table at `0x40B4D05E`) — byte/half/word mode
switch for w/search/fill. Parser `0x4004B428` is a strtol-like integer parser
(ctype table pool `0x40D64100`, sign handling `cmp #0x2D`, base in r2;
727 direct `BL` callers APP-wide).

**Automated indicators (all 323, first 0x80 bytes from handler VA):** 194 call
the parser `0x4004B428`; 249 call printf `0x40004064`. Caveat: the window can
cross a tiny thunk into its worker (by design for w/search/fill).

**Name-prefix groups (labels only, handler VAs in the Q3b census):**
`sd*` 55, `uart*` 28 (+20 `sdio*` overlapping the sd count), `dk*` 12,
`nand*` 12, `pv*` 12, `Test_*` 10, `ipc_*` 8, `cs*` 7, `usb*` 6, `cdsp*` 5,
`rtc*` 4, `iq*` 4, `htm*` 3, `rca*` 3. Any name in the write/erase/format/
upgrade/exec families (notably tier-2 `sramexec`, `dkerase`, `dkwr`, `fmt`,
`nandrw`, `rsvwr`, `sdfww`, `ampupgrade`, `uartfw`, `fw`) must be treated as
**dangerous at DEAD>** until its specific handler is inspected — the table
above covers the worst of them, not all.

## Q3d — Reachability tiers and boot order

BFS from CmdThreadEntry `0x401EFC38` over direct branches inside
FunctionIndex ranges (93 functions visited) reaches 26 of 35 registration
sites. Node split by registering site:

- **Tier 1 — at Cmd-thread start (235 nodes):** base 5 + all FC18 chain arrays
  except the UART array. These are registered synchronously in
  `CmdThreadEntry` (base `bl` at `0x401EFC40`, then the `0x40295888` chain),
  before the first prompt — hence available at DEAD> whenever the fault occurs
  after Cmd init.
- **Tier 2 — other/later sites (88 nodes):** all 8 direct-FB90 sites
  (`tspack*`, `cs*`/`wp*`/`q1`/`sramtask`/`sramexec`, `task/mem/que/sem/evt/
  mut/tmr/stack/all/nice`, `init/deinit/fsdump`, `cfg`, `attr/cap/zoom/abort/
  job/...`, `rst/i2c/gpio/...`, `hvc/h264/dec/fw/mod/mgt`) plus the UART
  FC18 array at `0x40345524` (27 `uart_*` nodes). Their owning init functions
  are **not** direct-branch reachable from CmdThreadEntry; they run (or not)
  from other module/app init paths.

Boot order (Q2b): tick → UART → thrMboot create → … → Cmd create
(`0x4000360C` when `[0x40E38074]!=0`, else via the `appInit` path at
`0x400F8758`) → registration chain + fault hooks + Wdg arm. Two consequences:
(1) a thrMboot hang does not by itself prove Cmd was ever created — scheduling
decides whether thrMboot spins before/after `sysAppInit` continues; (2) at a
Dec-30-style late fault, tier-1 is certainly present (Cmd thread ran), tier-2
presence depends on which module inits executed before the fault — **UNKNOWN
statically**, and exactly what a validator/live log would need to establish
per group. BFS blind spots: indirect calls, unindexed functions (e.g. the tick
wrapper at `0x4000C9D0` is unindexed), and BLX-register dispatch can only move
nodes from tier-2 to tier-1, never the reverse.

## Corrections to prior claims

- `[0x1000003C]` "readers" from earlier window scans: **false positives**;
  precise base-tracking finds 0 loads (Q2d). T-467 had no validator report;
  treat its reader-adjacent statements as superseded by this census.
- FIQ vector stub: first instruction is `sub lr,lr,#4` at `0x4000001C`, with
  `mov r1,#7` at `0x40000034` (not an immediate branch at `0x1C`).
- Counted "26 FC18 sites" includes the special stub at `0x402F9E4C`
  (`b 0x401EFC18` tail after the dump worker pop) — the walk handles it via
  branch-target map, not `BL`-only scanning.
- `rst` command toggles audio resets at `[0x10000030/34]`; it is unrelated to
  the `[0x1000003C]` reboot register despite the name.

## Single best next step (for the validator)

Re-run `python3 -B scripts/disassembly/t487_hang_dead.py` (expect exit 0,
66 PASS), then independently attack the two scoped negatives: (1) search for
*indirect* FBCC registrations (literal/pool refs to `0x401EFBCC`, BLX-register
sites in tier-2 init functions) to confirm/refute "tier-2 only"; (2) resolve
expiry arg `r4` provenance in wrapper `0x4000C378` to close the Wdg petting
period arithmetic. Either result narrows Q3d/Q2c without any device access.
