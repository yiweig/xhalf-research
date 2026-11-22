# T-176 — Arm membership of the non-boot `0xF2000000` stamp+post producers

**Task:** T-176 (Linear `XHF-320`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, no emulation, no writes under `firmware/`. **The UPD slice was not
opened.** Region is disjoint from T-174 (ingress bridge) and T-175 (set-B5 validation); no
T-174/T-175 files were touched. Nothing here is promoted; the lead owns canonical grades.

**Question (one, falsifiable).** T-173 (sealed @ `2248477`) proved the COLDDATA
`ModeSet(4)`+`UsbStart(1)` dispatcher's direct producer is byte==0-only (the host-init post
`0x10` → `ProcessPowerOnEvent` chain), while further UI sites also post `0xF2000000` and stamp
`[0x40E65950+0x1008] = 1`. Resolve (a) their exact enumeration, (b) each producer's entry chain
to a task/queue/message source, (c) the intersection with T-160's byte==1 init set, and (d) the
fork: **PASS-mount-arm-reachable / PASS-byte0-only / INCONCLUSIVE**.

---

## 0. Outcome

**PASS-byte0-only.** The producer set is **twelve** MOV-immediate `0xF2000000` sites: **one
boot-chain producer** (`0x4051790C` in `ProcessPowerOnEvent`, byte==0-only, T-173/T-175
validated) and **eleven further producers** — **ten pre-stamp sites in nine SetupMenu
"PowerOn" page handlers** plus **one post-stamp site in a media/mount UI event handler**
(`0x405AF0B4`). This independently reproduces T-175's corrected count and supersedes T-173's
"nine".

All eleven post on **queue 1** through `0x4006F330`, and the ten SetupMenu producers are
**registered** from cases 19–26 of the same COLDDATA dispatcher (messages `0xF2000013` …
`0xF200001A` build the eight PowerOn setup pages). In the byte==1 (mount) arm:

* queue 1 is **never created** — the only create call with id 1 is `0x400DFE2C`, whose only
  caller (`0x4001CE9C`) lies inside `devInitPrimary`'s byte==0 branch;
* the queue layer **fails closed** on a null handle (`0x40069964–74`), so a post there is
  dropped, not enqueued;
* the only consumer chain for the message (`pump 0x40402574 → central dispatcher 0x40400D50 →
  source router 0x404DB31C → UI dispatcher 0x404D51B0 → 0x40517B18`) is launched by the
  byte==0-only `"host"` thread, and the entry itself has exactly one static reference
  (`0x404D55B0`).

So **no producer can arm COLDDATA in the mount arm**, regardless of whether its own handler
could run there — and for the ten SetupMenu producers the page (and therefore the handler slot)
is not even created there, because the constructors run only downstream of those messages.
The mount arm's first-mode-set entry picture therefore consolidates on the console/EUC
candidates (`sys 37 4` via the command registry / F63's class), and the sequencing
question T-168 left open closes on this path.

Two honesty points, stated up front:

1. **The verdict rests on message delivery, not on producer reachability.** Registration of the
   ten SetupMenu handlers is DIRECT (constructor call sites inside dispatcher cases 19–26), but
   the runtime dispatch from the descriptor slot to the handler is indirect and its call site is
   not statically resolved. The eleventh (`FUN_405AEED8`) has **zero** references of any form in
   the slice, so its entry mechanism is UNKNOWN. Neither residual is needed for the verdict.
2. **The mount arm could still reach `ModeSet(4)` by a non-message route** only if such a route
   exists — T-173's census says the entry `0x40517B18` has exactly one static reference, and
   that reference sits behind this chain.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20, 0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-verified on every run (`xhalf.load_slice`, fail-closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed0…32a5`; 38.5 % byte coverage, direct `BL`/`BLX(imm)` edges only |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin, A32 B/BL/BLX(imm), LDR-literal, MOVW/MOVT, function index); independent raw-word decoders for MOV/MVN-immediate, STRH(register), CMP, ADR and the branch arithmetic. Capstone 5.0.7 used only for reading aid; **no assertion depends on it** |
| Command | `python3 scripts/disassembly/t176_nine_producers.py` (**86 checks, 0 FAIL**) |

Address convention: `va = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the
physical load address is UNKNOWN). Slice offset `= va − 0x40000000`; container offset
`= 0x8FE3D20 + slice offset`. Every range is **end-exclusive**.

**Validated/sealed context cited:** T-173 @ `2248477` (COLDDATA trigger; entry `0x40517B18`,
census, chain); T-175 @ `0553496` (validation: SUSTAIN-WITH-NARROWING, the 11-producer count);
T-160 @ `1d934af` / T-164 (arm census, `P` semantics, byte==1 service set); T-166 @ `fcd596e` /
T-170 (queue-1 creation and arm classification); T-168 @ `525b662`/`e2da98d` (mount-arm service
availability). Every word this report relies on is re-derived by the script; the reports are
cited for interpretation.

### Claim index

| ID | Claim | Status |
|---|---|---|
| T176-C0a–d | Provenance and decoder controls (branch, MOV-imm, STRH, slice hash) | PASS |
| T176-C1a–d | Enumeration: 12 MOV-imm sites = 1 boot + 11 non-boot; every site reaches the post helper | PASS |
| T176-C2a–f | Per-producer shape: stamp, first post `0xF00000A3`, `0xF2000000` post, shared tail, post-stamp site, UI event namespace | PASS |
| T176-C3a–e | Entry: 9 handlers registered once via constructors into `0x413B7828` slots; no direct callers; `FUN_405AEED8` unreferenced | PASS |
| T176-C3f–g | The 8 constructors are called from COLDDATA dispatcher cases 19–26 (`0xF2000013`…`0xF200001A`); one console-side extra site (`LanguageInit`, `0x4068243C`) | PASS |
| T176-C4a–f | Queue 1 pinning, null-handle fail-closed, unique id-1 creation, byte==0-only initializer | PASS |
| T176-C5a–f | Consumer chain (pump → dispatcher → router → UI dispatcher → COLDDATA entry) is queue-1/byte==0-only | PASS |
| T176-C6a–d | Arm split; byte==1 tail block; mount-arm worker has no edge into the chain | PASS |
| T176-C7a–e | T-160 byte==1/both-arm sets disjoint from every producer and consumer node; OSD thread appInit-only | PASS |

---

## 2. (a) Enumeration from primary bytes

**Method.** Scan every aligned 32-bit word for a data-processing **immediate** `MOV`/`MVN` with
`Rd = 0` whose rotated-immediate value is exactly `0xF2000000` (**all four condition codes**,
any rotate — `0xE3A004F2` and `0x03A004F2` both appear). For each hit, resolve the post: a
`BL 0x4006F330` within nine words, or a `B`/`Bcond` within nine words whose target block
contains such a `BL` within ten words. Complementary checks: no **aligned literal word** equals
`0xF2000000` and **no MOVW/MOVT pair** builds it in `r0` (slice-wide), so the MOV-immediate
form is the complete value-construction set observed. *Blind spot:* an `add`/`orr` composition
of the constant (not observed).

**Result: 12 sites, all reaching the queue-1 post helper.**

| # | `mov r0,#0xF2000000` | post site | via | containing function | role |
|---:|---|---|---|---|---|
| 1 | `0x4051790C` | `0x40517910` | direct `BL` | `0x40517454` `ProcessPowerOnEvent` | **boot chain** (byte==0, T-173/T-175) |
| 2 | `0x4047AC5C` | `0x4047AC6C` | direct `BL` | `FUN_4047AA98` | PowerOn ▶ OpGuide handler |
| 3 | `0x4047EE30` | `0x4047EE40` | direct `BL` | `FUN_4047EC4C` | PowerOn ▶ FilmCamMode handler |
| 4 | `0x4047F1D4` | `0x4047F1E4` | direct `BL` | `FUN_4047F038` | `SetupMenuPowerOnAutoPowerOffTempHandler` |
| 5 | `0x4047F42C` | `0x4047F43C` | direct `BL` | `FUN_4047F278` | `SetupMenuPowerOnAutoPowerOffTempConfirmHandler` |
| 6 | `0x4047FC10` | `0x4047FC20` | direct `BL` | `FUN_4047FAAC` | `SetupMenuPowerOnActivityRecordHandler` |
| 7 | `0x404801E4` | `0x404801F4` | direct `BL` | `FUN_4048004C` | `SetupMenuPowerOnAppHandler` |
| 8 | `0x4048062C` | `0x4048063C` | direct `BL` | `FUN_4048043C` | `SetupMenuPowerOnDateTimeHandler` |
| 9 | `0x404827D8` | `0x404827E8` | direct `BL` | `FUN_4048259C` | `SetupMenuPowerOnAreaHandler` |
| 10 | `0x4048321C` | `0x4048322C` | direct `BL` | `FUN_40483048` | `SetupMenuPowerOnLanguageHandler` |
| 11 | `0x4048337C` | `0x4048322C` | tail `b 0x40483224` (site `0x40483384`) | `FUN_40483048` | same handler, second path (**T-175 addition**) |
| 12 | `0x405AF0B4` | `0x405AF0D8` | `moveq` + `beq 0x405AF0D0` | `FUN_405AEED8` | media/mount error handler (**T-175 addition**) |

**Correction to the sealed input.** T-173's "nine further producers" is an undercount of the
`mov`-immediate form: sites **11** and **12** are real. Site 11 is a second return-to-mode path
inside the Language handler that stamps `[+0x1008]=1` (`0x40483358–64`) and posts
`0xF00000A3` (`0x40483378`) before branching into the shared `0x40483224` tail. Site 12 is a
conditional producer: `moveq r0,#0xF2000000` gated on `ldrh [0x40E65950+0xF8E]==0`, `BL` at
`0x405AF0D8`, **stamp after the post** (`0x405AF0E4/0x405AF0E8`). Both are verified by the
script (T176-C2c/C2d/C2e) and agree with T-175.

---

## 3. Per-producer arm-classification table (the deliverable)

`arm` is the answer to the fork for that producer: **can this producer cause `ModeSet(4)` in the
byte==1 arm?** The evidence column names the exact bytes.

| # | producer (mov) | handler / dispatcher | registration (constructor → descriptor slot) | post-block gate (primary bytes) | arm | grade |
|---:|---|---|---|---|---|---|
| 2 | `0x4047AC5C` | `FUN_4047AA98` `[0x4047AA98,0x4047AC80)` | case 26 (`0xF200001A`) → `FUN_4047EB74` "…OpGuideInit" `0x40517FC0`; loads handler at `0x4047EBE4` → `[+0xE0]` | **direct event case**: `ldr r3,=0xF1000038` `0x4047AB00`; `cmp r0,r3` `0x4047AB04`; `bne` `0x4047AB08`; `b 0x4047AC20` `0x4047AB0C` | **no** — post is queue 1, absent in mount arm | DIRECT (queue + registration) |
| 3 | `0x4047EE30` | `FUN_4047EC4C` `[0x4047EC4C,0x4047EE54)` | case 25 (`0xF2000019`) → `FUN_4047EF58` "…FilmCamModeInit" `0x40517F4C`; `0x4047EFD0` → `[+0x120]` | UI-state byte `[0x40E6BC10+0x2A] == 0` (`0x4047EDD4/DC/E4/E8`) inside the `0xF1000038` case (`0x4047ECC0 → 0x4047EDD4`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 4 | `0x4047F1D4` | `FUN_4047F038` `[0x4047F038,0x4047F248)` | case 24 (`0xF2000018`) → `FUN_4047F950` "…AutoPowerOffTempInit" `0x40517ED8`; `0x4047F9C8` → `[+0x160]` | `[0x40E6BC10+0x29]` then `[+0x2A]` tests (`0x4047F16C–0x4047F190`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 5 | `0x4047F42C` | `FUN_4047F278` `[0x4047F278,0x4047F450)` | same case 24 → same ctor; `0x4047FA38` → `[+0x1AC]` | `[0x40E6BC10+0x29]` / `[+0x2A]` tests (`0x4047F3B0–0x4047F3E4`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 6 | `0x4047FC10` | `FUN_4047FAAC` `[0x4047FAAC,0x4047FCB4)` | case 23 (`0xF2000017`) → `FUN_4047FF68` "…ActivityRecordInit" `0x40517E64`; `0x4047FFE8` → `[+0x1F8]` | `[0x40E6BC10+0x13] == 0` (`0x4047FBA8/BC/C8`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 7 | `0x404801E4` | `FUN_4048004C` `[0x4048004C,0x40480208)` | case 22 (`0xF2000016`) → `FUN_4048035C` "…AppInit" `0x40517DF0`; `0x404803D4` → `[+0x244]` | `[+0x13]`, `[+0x29]`, `[+0x2A]` tests (`0x40480154–0x4048019C`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 8 | `0x4048062C` | `FUN_4048043C` `[0x4048043C,0x404807F0)` | case 21 (`0xF2000015`) → `FUN_40482318` "…DateTimeInit" `0x40517D7C`; `0x404823C4` → `[+0x304]` | `[+0x11]`, `[+0x12]`, `[+0x13]`, `[+0x29]` tests (`0x404805C4–0x404805F4`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 9 | `0x404827D8` | `FUN_4048259C` `[0x4048259C,0x404828D8)` | case 20 (`0xF2000014`) → `FUN_40482D6C` "…AreaInit" `0x40517CE4`; `0x40482DF4` → `[+0x410]` | `[+0x29]`, `[+0x2A]` tests (`0x40482790–0x404827A4`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 10 | `0x4048321C` | `FUN_40483048` `[0x40483048,0x40483390)` | case 19 (`0xF2000013`) → `FUN_40484374` "…LanguageInit" `0x40517C6C`; `0x404843F4` → `[+0x674]` | `[+0x13]`, `[+0x29]`, `[+0x2A]` tests (`0x404831C0–0x404831E8`) | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 11 | `0x4048337C` | same handler | same | second path: `[+0x2A]` test (`0x40483330–0x40483334`), then tail branch | **no** — same | DIRECT (registration) + DATA FLOW (gate) |
| 12 | `0x405AF0B4` | `FUN_405AEED8` `[0x405AEED8,0x405AF0F4)` | **none found** — 0 branches, 0 word pointers, 0 MOVW/MOVT, 0 ADR in the slice | UI state word `[0x40E65950+0xF8E] == 0` (`0x405AF0A4–0x405AF0B8`), `moveq` | **no** — post is queue 1; entry mechanism UNKNOWN | DIRECT (queue) + UNKNOWN (entry) |

The nine SetupMenu handlers are **event-id dispatchers**: each compares its incoming `r0`
against the UI message/key namespace at function head — e.g. `FUN_4047AA98` against
`{0xF000000F, 0xF0000012, 0xF0000032, 0xF1000038, 0xF1000041, 0xF6000001}`,
`FUN_40483048` against `{0xF0000001, 0xF0000007, 0xF0000009, 0xF000000F, 0xF0000012,
0xF0000016, 0xF1000036}`, `FUN_405AEED8` against `{0xF0000003, 0xF0000004, 0xF0000007,
0xF2000024}`. Every recorded constant is `≥ 0xF0000000` (script check T176-C2f), i.e. these are
UI event handlers, not small-index object dispatchers.

---

## 4. (b) Entry chains to a task/queue/message source

### 4.1 The ten SetupMenu producers — registration chain (DIRECT)

Each handler entry occurs **exactly once** as a 32-bit word in the slice; that word is the
literal-pool value loaded by exactly one constructor (T176-C3a/C3e), and the constructor stores
it into the RAM descriptor array at `0x413B7828` (`r4` is that base in all eight constructors).

The constructors are invoked from **cases 19–26 of the COLDDATA dispatcher itself** — messages
`0xF2000013` … `0xF200001A`:

| case | message | case body | constructor (call site) | slot | handler |
|---:|---|---|---|---|---|
| 19 | `0xF2000013` | `0x40517C00` | `0x40484374` LanguageInit (`0x40517C6C`) | `+0x674` | `0x40483048` (producers 10, 11) |
| 20 | `0xF2000014` | `0x40517C78` | `0x40482D6C` AreaInit (`0x40517CE4`) | `+0x410` | `0x4048259C` (9) |
| 21 | `0xF2000015` | `0x40517CFC` | `0x40482318` DateTimeInit (`0x40517D7C`) | `+0x304` | `0x4048043C` (8) |
| 22 | `0xF2000016` | `0x40517D84` | `0x4048035C` AppInit (`0x40517DF0`) | `+0x244` | `0x4048004C` (7) |
| 23 | `0xF2000017` | `0x40517DF8` | `0x4047FF68` ActivityRecordInit (`0x40517E64`) | `+0x1F8` | `0x4047FAAC` (6) |
| 24 | `0xF2000018` | `0x40517E6C` | `0x4047F950` AutoPowerOffTempInit (`0x40517ED8`) | `+0x160` / `+0x1AC` | `0x4047F038` (4) / `0x4047F278` (5) |
| 25 | `0xF2000019` | `0x40517EE0` | `0x4047EF58` FilmCamModeInit (`0x40517F4C`) | `+0x120` | `0x4047EC4C` (3) |
| 26 | `0xF200001A` | `0x40517F54` | `0x4047EB74` OpGuideInit (`0x40517FC0`) | `+0x0E0` | `0x4047AA98` (2) |

**This is the registration path.** No page — and therefore no handler slot — exists until one
of these eight messages is dispatched, and every one of them is delivered by the queue-1 pump
(§5). The constructors are additionally called from the page handlers themselves (30 call
sites inside `[0x4047A000,0x4049A000)` — navigation re-initialises a page), and
`LanguageInit` also from one console-command site — the token `poweron_lang`
(string `0x40CE6F0A`) in an unindexed `0x4068xxxx` command dispatcher, call at `0x4068243C` —
which only fills the descriptor slot (caveat in §7/§8).

The dispatch from a descriptor slot to the handler is indirect and **not** statically resolved:
no read of these slots in the SetupMenu region is followed within 15 instructions by an
indirect call (the only
`+0xE0`/`+0x120` slot reads in `[0x40470000,0x404A0000)` are geometry computations at
`0x4049C2F4`/`0x4049C9F0` on a different object). What is proven is the *registration*; the
runtime slot dispatch is the one remaining INDIRECT link and is why the producers' own
execution is not claimed.

### 4.2 The eleventh producer — no entry (UNKNOWN)

`FUN_405AEED8` has **zero** references of any form in the APP slice: no `B`/`BL`/`BLX(imm)`, no
32-bit word (aligned or unaligned) equal to the entry or `entry|1`, no MOVW/MOVT pair, no ADR
(T176-C3d). It is an event-id handler (`0xF0000003/4/7`, `0xF2000024`) whose registration
mechanism is outside the slice (runtime-built table, relocation, or another image). Its strings
(`"----------->card in or lock send MSG_KEY_POWER_OFF"`, `"mount fail send MSG_KEY_POWER_OFF"`)
place it in the media/mount UI error family.

### 4.3 Message source: queue 1

Both families post through `0x4006F330`, which pins **queue id 1** (`0x4006F33C mov r0,#1`,
then `BL 0x4006993C`) — the same primitive T-173/T-166 established. Each of the ten SetupMenu
producers posts **two** messages: `0xF00000A3` first, then `0xF2000000` (T176-C2b). The
`0xF2000000` message is consumed by the central dispatcher's default path, exactly as in
T-173.

---

## 5. (c) Intersection with T-160's byte==1 init set

T-160's byte==1 arm adds: disk enumeration `0x4001C918`, registry install `0x4067D3D8`,
power/charger `0x40124A38`/`0x40124B74`, the `IsrCallback` thread `0x404077A8`, and
`cmdTaskInit 0x401EFC90`; both arms carry the console, VFS/`/RAM`, `devInitPrimary` and
`ampIpcInit`. **None of the eleven producers, their constructors, the post/receive helpers, the
pump, the routers or the COLDDATA entry is in either set** (T176-C7c/C7e) — an address-set
intersection, which is necessary but not a reachability proof. The reachability part is the two
bounded edge censuses over the mount arm's own code paths:

* the byte==1 `devInitPrimary` tail block `[0x4001CDA8,0x4001CDFC)` has **no** branch to any
  producer, constructor, post helper, pump or dispatcher (T176-C7d);
* the mount-arm worker `[0x40407398,0x404076BC)` has 43 distinct branch targets, **none** to
  the post helper, receive helper, pump, central dispatcher, router, UI dispatcher or COLDDATA
  entry (T176-C6d).

The only thread that runs the queue-1 consumer is created by `0x400DFE10` under
`devInitPrimary`'s byte==0 branch: `0x400DFE2C` creates queue 1; `0x400DFE58` loads entry
`0x400DFD78`; `0x400DFE60` loads the name `"host"`; `0x400DFE64` calls the thread create. The
word `0x400DFD78` occurs **once** in the slice (pool `0x400DFE80`), so no other thread is
created with that entry (T176-C5b). The launcher `0x400DFD78 → 0x40207B60 → 0x400DEC84`
(`App_Main`) runs the pump loop `0x400DEFD0` (T176-C5c/C5d).

---

## 6. (d) Verdict and link grades

**PASS-byte0-only**, at the level of the fork's question (*can any producer arm COLDDATA in the
mount arm?*): **no**.

| Link | Grade | Evidence |
|---|---|---|
| L1 every producer's `0xF2000000` reaches `BL 0x4006F330` | **DIRECT** | 12/12 sites, T176-C1b |
| L2 the post helper pins queue 1 | **DIRECT** | `0x4006F33C mov r0,#1` |
| L3 the queue layer drops a post to a null handle | **DIRECT** | `0x40069948/4C` handle load; `0x40069964/68/70` null test; error return `0x40069A2C` |
| L4 queue 1's only create is `0x400DFE2C`; its only caller is `0x4001CE9C` | **DIRECT** | literal-id census of 21 create sites; caller census |
| L5 that caller is on the byte==0 branch of `devInitPrimary` | **DIRECT** | `0x4001CDA4 beq 0x4001CDFC`; no bypass branch (T176-C6b) |
| L6 the mount arm leaves before the host-init block | **DIRECT** | `0x4001CDF8 b 0x404077A8` |
| L7 the consumer chain is queue-1-only | **DIRECT + scoped negative** | pump `0x4040259C` receive → `0x404025F8` dispatch; the six non-pump dispatcher callers pass `0xF2000080`/`0xF100000B` |
| L8 COLDDATA entry has one reference, behind the chain | **DIRECT** | `0x404D55B0 b 0x40517B18`; router/UI-dispatcher caller sets are singletons |
| L9 the ten SetupMenu producers are registered only downstream of the byte==0 message machine | **DIRECT (registration)**; runtime slot dispatch **UNKNOWN** | dispatcher cases 19–26 → constructor → descriptor slot; event-id dispatch sets |
| L10 the eleventh producer's own entry | **UNKNOWN** | zero references |
| L11 runtime values: queue handle at the time of a hypothetical post; page-state flags; whether any device takes the byte==1 arm | **not claimed** | runtime facts |

**What the verdict does and does not say.** It does **not** say "the eleven handlers cannot
execute in the mount arm" — for ten, registration is downstream of the byte==0 message machine
and the remaining slot dispatch is unresolved; for one, the entry is unknown. It says: **their messages cannot be delivered and consumed there**, so none of them can
trigger `sp5kUsbModeSet(4)`/`sp5kUsbStart(1)`, and the mount arm's COLDDATA entry must come from
the non-message route (the console/EUC `sys 37 4` lane), which T-173's census leaves as the only
other way to set the flag.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | Exactly 12 MOV-immediate `0xF2000000` sites | every aligned word, all condition codes and rotates; MOV and MVN; post resolution by BL or tail branch | an `add`/`orr`/`sub` composition of the constant; a `MOVW/MOVT` pair (checked: none); a value coming from memory (checked: no aligned literal word) |
| N2 | Every one of the 12 posts on queue 1 | post resolution checks the helper target `0x4006F330` only | a second post helper that maps to queue 1 by another path |
| N3 | Queue 1 is created only at `0x400DFE2C` | all 21 call sites of `0x40069844`; literal `r0==1` | a **runtime-computed** id 1 at one of the 14 memory-valued create sites (T-166 N3, unchanged) |
| N4 | The only consumer of the trigger is the queue-1 pump | all direct callers of `0x40400D50`; router/UI-dispatcher caller sets | indirect/computed calls into the dispatcher; another image |
| N5 | The mount-arm worker has no edge into the chain | 43 branch targets in `[0x40407398,0x404076BC)` | indirect calls from that code; callbacks it registers |
| N6 | The nine SetupMenu handlers have no direct caller | whole-slice `B`/`BL`/`BLX(imm)`, word, MOVW/MOVT, ADR census | the descriptor dispatch is indirect by design — that *is* the entry; one page constructor (`LanguageInit`) also has a console-side caller at `0x4068243C` |
| N7 | `FUN_405AEED8` is unreferenced | same five forms | runtime-built pointer tables, relative-offset tables, relocation, other images — **largest hole for this producer's entry** |
| N8 | `[0x40E65950+0x1008]` stamps are `#1` | `movw #0x1008` + `strh` with a value register set to 1 near each site | a wider `str`/`strh` alias or a computed `0x1008` |
| N9 | No aligned literal or MOVW/MOVT builds `0xF2000000` | whole slice | computed construction (N1) |

**Runtime facts deliberately not claimed:** the queue-1 handle's value at any instant; the
page-state bytes' values; whether a given retail device takes the byte==1 arm; whether the ten
handlers are ever dispatched; whether `FUN_405AEED8` is ever invoked.

---

## 8. Alternatives considered

1. **"One of the nine is a mount-arm producer because it is not in `appInit`."** Excluded at the
   delivery level: the post target is queue 1, which the mount arm never creates, and the
   consumer is launched by the byte==0-only `"host"` thread. Even a handler that ran there would
   post into a null handle (error return) and no pump would exist.
2. **"The mount arm's `IsrCallback` tick could dispatch UI messages."** No: 43 distinct branch
   targets in the tick, none to any queue-1 receive, the pump, the dispatcher, the router, the
   UI dispatcher, the post helper or COLDDATA.
3. **"The nine handlers are case bodies of the central dispatcher."** They are not: their only
   reference is a constructor pool word, they are stored in the `0x413B7828` descriptor array,
   and their event sets are the UI key/message namespace. Their *constructors*, however, are
   called from cases 19–26 of the COLDDATA dispatcher — which is the registration path, and it
   reinforces the byte==0 conclusion rather than weakening it.
4. **"The `0x405AF0B4` site is a mount-arm path because it is a mount-error handler."** It is a
   *UI* handler for mount/card errors; its post still goes to queue 1, and it has no static
   caller at all. A mount error in the byte==1 arm could run the handler (entry unknown) but the
   post cannot be delivered.
5. **"Queue 1 might be created by a computed id in the mount arm."** Not excluded (N3). If it
   were, the message still needs a receiver that calls `0x40400D50`; the only such receiver is
   the pump thread, which is not created there. A computed-id queue-1 create without the pump
   would make delivery possible only to some other consumer, and no other consumer routes to
   the dispatcher.
6. **"The console can construct the Language page in the mount arm (`poweron_lang`), so that
   producer is mount-reachable."** That command only fills the descriptor slot; it does not
   dispatch the handler (the slot dispatch is indirect and UI-driven), and even a dispatched
   handler would post into the absent queue 1. So it changes the registration story for one
   page, not the arm verdict.

---

## 9. Single best next experiment

**Question:** does the byte==1 arm's console/command registry make `sys 37` (the `+0x6A`
writer) reachable without the message machine — i.e., is the EUC-lane `sys 37 4` route live in
the mount arm?

**Method (offline, ~2–3 h, ~4 functions):** the mount arm installs the debug-command registry at
`0x4067D3D8` (`0x4001CDC8`). Confirm that registry includes the `sys`/`clbt` entries (T-159's
shell table census) and that `sys 37 <n>` reaches `0x40673CDC` → `strh [+0x6A]` → the
`COLDDATA.BIN` save (`0x40125E4C(0x400)`), with no dependence on queue 1. If it does, the mount
arm's operator-free first-mode-set route is the F63 console/EUC lane, and T-168's sequencing gap
is closed end-to-end at the code level (the only remaining unknowns become the runtime
`P == 1` conjunction and console availability).

**Why it is the smallest decisive step:** T-176 closes the message-machine route in the mount
arm; the only other route T-173 left open is the shell writer, and its install site is already
on the byte==1 path. This experiment either confirms that route (decision: COLDDATA flag can be
armed in the mount arm from the host) or finds that the registry lacks `sys` there (decision:
the mount arm needs a different flag-setting primitive).

---

## 10. Reproduction and key addresses

```sh
python3 scripts/disassembly/t176_nine_producers.py          # 86 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t176_nine_producers.py --json   # machine-readable
```

The script verifies the slice SHA-256 through `xhalf.load_slice` before the first query (a
mismatch aborts with exit 1), imports the shared decoders and index, and prints the evidence for
every assertion. It writes nothing to the repository, the index or the firmware.

| VA | slice off | container off | role |
|---|---|---|---|
| `0x4047AA98` | `0x47AA98` | `0x0945E7B8` | OpGuide handler (producer 2) |
| `0x4047AC5C` / `0x4047AC6C` | `0x47AC5C` / `0x47AC6C` | `0x0945E97C` / `0x0945E98C` | first SetupMenu `mov` / `BL 0x4006F330` |
| `0x4047EC4C` | `0x47EC4C` | `0x0946296C` | FilmCamMode handler (producer 3) |
| `0x4047F038` | `0x47F038` | `0x09462D58` | AutoPowerOffTemp handler (producer 4) |
| `0x4047F278` | `0x47F278` | `0x09462F98` | APOTempConfirm handler (producer 5) |
| `0x4047FAAC` | `0x47FAAC` | `0x094637CC` | ActivityRecord handler (producer 6) |
| `0x4048004C` | `0x48004C` | `0x09463D6C` | App handler (producer 7) |
| `0x4048043C` | `0x48043C` | `0x0946415C` | DateTime handler (producer 8) |
| `0x4048259C` | `0x48259C` | `0x094662BC` | Area handler (producer 9) |
| `0x40483048` | `0x483048` | `0x09466D68` | Language handler (producers 10, 11) |
| `0x405AEED8` | `0x5AEED8` | `0x09592BF8` | media/mount UI handler (producer 12) |
| `0x405AF0B4` / `0x405AF0D8` | `0x5AF0B4` / `0x5AF0D8` | `0x09592DD4` / `0x09592DF8` | conditional `moveq` / post |
| `0x4006F330` | `0x06F330` | `0x09053050` | post helper (queue 1) |
| `0x4006993C` | `0x06993C` | `0x0904D65C` | queue layer (null-handle fail-closed) |
| `0x400DFE2C` | `0x0DFE2C` | `0x090C3B4C` | only queue-1 create |
| `0x400DFE58` / `0x400DFE60` | `0x0DFE58` / `0x0DFE60` | `0x090C3B78` / `0x090C3B80` | `"host"` thread entry / name |
| `0x4001CDA4` | `0x01CDA4` | `0x09000AC4` | boot-byte branch (`beq 0x4001CDFC`) |
| `0x40402574` | `0x402574` | `0x093E6294` | queue-1 pump |
| `0x40400D50` | `0x400D50` | `0x093E4A70` | central message dispatcher |
| `0x404DB31C` | `0x4DB31C` | `0x094BF03C` | message-source router |
| `0x404D51B0` | `0x4D51B0` | `0x094B8ED0` | UI dispatcher |
| `0x404D55B0` | `0x4D55B0` | `0x094B92D0` | sole reference to COLDDATA entry |
| `0x40517B18` | `0x517B18` | `0x094FB838` | COLDDATA case dispatcher (`add r0,#0x0E000000`) |
| `0x400F8624` / `0x400F86F4` | `0x0F8624` / `0x0F86F4` | `0x090DC344` / `0x090DC414` | OSD/UI thread creator / `appInit` |

---

## 11. Explicit non-claims

This report does **not** establish: that any producer runs on a device; that the SetupMenu or
media handlers are ever dispatched; that `FUN_405AEED8` is live rather than dead code; the
runtime value of the queue-1 handle or of the page-state bytes; that the byte==1 arm is taken;
that `sys 37` is usable/registered in the mount arm; that `ModeSet(4)` executes; or anything
about the UPD or Linux images. The arm verdict is a static statement about **message delivery
and the consumer chain**, and is scoped to the APP slice.

**Validator focus.** (1) Re-derive the 12-site MOV-immediate census and the post resolution
(include the condition-code variants at `0x405AF0B4`). (2) Re-derive queue-1 creation
(`0x400DFE2C` ← `0x4001CE9C`), the null-handle fail-closed path, and the pump thread's single
entry reference. (3) Re-check the two added sites (`0x4048337C` tail branch; `0x405AF0B4`
post-then-stamp). (4) Confirm the descriptor registration chain (constructor LDR → `str` slot,
base `0x413B7828`) and the case 19–26 mapping to `0xF2000013`…`0xF200001A`; check that
`FUN_405AEED8` really has zero references under an independent reference finder.
