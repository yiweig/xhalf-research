# T-173 — The COLDDATA power-on trigger: extent, reference census, entry trace, flag decode

**Task:** T-173 (Linear `XHF-315`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** offline read-only static analysis under the owner's blanket offline-analysis
permission (recorded on `XHF-13`). No device, no emulation, no writes to `firmware/`.
**Scope:** the APP slice only; the UPD slice was not opened. H13 recovery is context only —
nothing here is recovery evidence.

**Question (one, falsifiable):** the validated persistence lead (T-159 @ `b537be1`, sustained
T-167 @ `f1558b7`) records that `sys 37`, `clbt usbmode\|boottype` and `DPC` write
`CalibData+0x6A/+0x68` and save `A:\RO_RES\COLDDATA.BIN`, and that a power-on routine performs
`sp5kUsbModeSet(4)` + `sp5kUsbStart(1)` from the saved flag — **with no direct `BL` caller
found**. Resolve (a) the containing function's extent, (b) the complete reference census,
(c) the caller chain to a boot-reachable entry classified by arm, (d) the flag decode and the
writer correspondence.

## Outcome

**PASS-boot-reachable.** The function's true entry is **`0x40517B18`**, four bytes before the
`0x40517B1C` that T-159/T-167 censused; `0x40517B1C` is its `push`. The entry **has exactly one
static reference**: a direct tail branch at **`0x404D55B0`**, the shared default arm of a
36-case UI message dispatcher. That dispatcher is entered from the APP's boot path, so the
`ModeSet(4)` site is **reachable without an operator** — via the `byte == 0` (full `appInit`)
arm — and the persisted `FgUsbMode` field decides, on the next power-on, whether the mode-4
personality is selected.

The claim that the trigger is "genuinely unresolved" (T-167's wording) is **narrowed to
false**: the byte-level findings of T-159/T-167 all reproduce, but the entry address they used
was off by one word and therefore had no reference.

**One consequential caveat, stated up front:** the traced boot route is `byte == 0` only. The
`byte == 1` (mount) arm leaves `devInitPrimary` by a frame-restoring tail call **before** the
host-task-init block, so this route does not run there. Nine further UI sites also post the
trigger message with the same state value; their reachability and arm membership were **not**
established, so the mount arm's entry picture is *not* closed by this task either way.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20, 0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-verified on every run (`xhalf.load_slice`, fail-closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed0…32a5`; **38.5 %** byte coverage, direct `BL`/`BLX(imm)` edges only |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, `decode_word`, `decode_word` MOVW/MOVT pairs); Capstone 5.0.7 for disassembly display and the Thumb-candidate A32-stream check; independent raw-word masks for every census class below |
| Command | `python3 scripts/disassembly/t173_colddata_trigger.py` (41 checks, 0 FAIL) |

Address convention: `va = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the
physical load address is UNKNOWN). All ranges are **end-exclusive**.

Validated context cited: T-159 @ `b537be1`; T-167 @ `f1558b7`; T-160 @ `1d934af` (validated
T-164); T-168 @ `525b662`/`e2da98d`. Every word this report relies on is re-derived by the
script; the reports are cited for interpretation only.

### Claim index

| ID | Claim | Status |
|---|---|---|
| T173-C0 | Decoder control: independent mask and `xhalf` agree on a known `BL` | PASS |
| T173-C1a–e | Extent, jump table, table[0] = the case holding `ModeSet(4)`, index arithmetic, pool boundary | PASS |
| T173-C2a–g | Complete reference census (7 form classes) | PASS |
| T173-C3a–l | Caller/message chain, link by link, plus the alternate-producer set | PASS |
| T173-C4a–b | Uniqueness of the message-0x10 producer and of its entry into the dispatcher | PASS |
| T173-C5a–f | Flag decode: both getters, the derived byte, both gates, the boot-config test | PASS |
| T173-C6a–c | Writer correspondence (`+0x6A` / `+0x68`) and the derived-byte writer/reader census | PASS |
| T173-C7a–e | Per-arm classification of the traced route | PASS |

---

## 2. (a) The containing function — extent and relationship of the two addresses

```
0x40517B18  E280040E  add  r0, r0, #0x0E000000      <-- TRUE ENTRY (pre-entry of the reported address)
0x40517B1C  E92D4070  push {r4, r5, r6, lr}         <-- the address named by T-159/T-167
0x40517B20  E3500023  cmp  r0, #0x23
0x40517B24  979FF100  ldrls pc, [pc, r0, lsl #2]    <-- table base = 0x40517B2C
0x40517B28  EA000296  b    0x40518588               <-- out-of-range default
0x40517B2C  ...       36-slot table [0x40517B2C, 0x40517BBC)
...
0x405180F0  ...       case 0 body
0x405181D8  EBF9D53C  bl   0x4038D6D0               <-- sp5kUsbModeSet(4)
0x405181E0  EBF9D55F  bl   0x4038D764               <-- sp5kUsbStart(1)
0x40518588  E8BD8070  pop  {r4, r5, r6, pc}         <-- shared default / last body word
0x4051858C  ...       literal pool [0x4051858C, 0x40518638)
0x40518638  E92D4010  push {r4, lr}                 <-- next function begins
```

* **Extent:** `[0x40517B18, 0x40518588)` is the executable body; the literal pool
  `[0x4051858C, 0x40518638)` belongs to it (max consumed pool word at `0x40518634`). Total
  function `[0x40517B18, 0x40518638)`.
* **Relationship of the two validated anchors:** `0x40517B1C` is +4 from the entry and is the
  `push`; the `ModeSet(4)` site `0x405181D8` is inside **case 0**, selected by table index 0.
* **What the entry does:** `add r0, r0, #0x0E000000` = `sub r0, r0, #0xF2000000` (mod 2³²):
  it translates the message namespace `0xF2000000+n` into the case index `n`, then dispatches
  `0…0x23` through the table. Case 0 = `0xF2000000`.
* **Table shape:** 36 slots, **16 distinct case bodies in 17 non-default slots** (index 4 and 15
  share `0x40517FC8`) and **19 slots** on the shared default `0x40518588`.

**Index arithmetic, mechanically:** `0xF2000000 + 0x0E000000 = 0x1_00000000 ≡ 0x00000000`
(mod 2³²) `≤ 0x23` → `ldrls pc,[pc,r0,lsl #2]` with `r0 = 0` reads `[0x40517B24+8+0] = table[0]
= 0x405180F0` (case 0). No `cmp`/`cmn` immediate and no literal word anywhere equals
`0xF2000000` (T173-C2g), so this message cannot take any other dispatcher's compare-tree case.

---

## 3. (b) Complete reference census for the function

Method: the whole 14,910,464-byte slice; every class scanned over **all** aligned words and,
for pointer values, over **all byte offsets** (so unaligned table entries are covered). Two
decoders were used per class — an independent raw mask here and `xhalf.decode_word` — and the
control in T173-C0 checks both against a known `BL` (`0x40401264 → 0x40517454`).

| # | Form | Method / mask | Target `0x40517B18` | Target `0x40517B1C` |
|---|---|---|---|---|
| 1 | A32 `B`/`BL` | bits 27:25 = `101`, cond ≠ `1111`; `target = pc+8 + sext(imm24<<2,26)` | **1: `0x404D55B0`** | 0 |
| 2 | A32 `BLX(imm)` | cond = `1111`, bits 27:25 = `101`; `H` enters at bit 1 | 0 | 0 |
| 3 | Aligned literal / table / descriptor words | 32-bit equality at every 4-byte offset (dispatch, command and message tables; thread/function-pointer stores) | 0 | 0 |
| 4 | Unaligned byte-pattern occurrences | little-endian 4-byte search at every offset | 0 | 0 |
| 5 | A32 `MOVW`+`MOVT` pairs | bits 27:24 = `0011`, opcode `0000`/`0100`, same `Rd`, ±1 word | 0 (of 316 pairs) | 0 |
| 6 | A32 `ADR` (`ADD`/`SUB Rd,PC,#imm`) | bits 27:25 = `010`, `Rn = 1111` | 0 | 0 |
| 7 | Thumb-2 `BL`/`BLX` pairs | halfword grid, `h1 & 0xF800 = 0xF000`, `h2 & 0xD000 ∈ {0xD000,0xC000}`, 25-bit signed offset | 4 lexical candidates — all rejected (below) | 0 |
| 8 | Thumb `MOVW`/`MOVT` pairs | `h1 & 0xFBF0 ∈ {0xF240,0xF2C0}` | 0 | 0 |

**Rows 1–2 are the executable-reference result: the function has exactly one static reference,
the tail branch at `0x404D55B0`.** Rows 3–6 and 8 are empty, which is why the function is
absent from the index and why T-159/T-167 (scanning `0x40517B1C`) saw no caller.

**Row 7, the four Thumb candidates.** They are `0x4016F930`, `0x40663A80`, `0x406EFA70`,
`0x40AC60EC`; each *lexically* decodes as a Thumb `BL` whose target lands inside the body.
All four are rejected as lexical noise, with per-site evidence:

* none of the four addresses — nor `site|1`, the Thumb-bit form a `bx`/`blx` would need — occurs
  as a 32-bit word **anywhere** in the image (0 occurrences each), so no loaded pointer can
  transfer control to them in T32 state;
* three of the four are the first byte of an **A32 `BL` instruction inside a coherent A32
  function** (`push {r3,r4,r5,lr}` at `0x4016F928`; `mov r1,sl` at `0x40663A7C`; `b`/`mov r0,r4`
  at `0x406EFA68..6C`). The Thumb decode is a re-reading of A32 bytes;
* `0x40AC60EC` sits in a region where A32 decoding fails (`… ldrbteq`, `.byte`, `blx` garbage);
  its 8 bytes are non-code data.

**Interpretation.** The only way into `0x40517B18` is a fall-through-free branch from
`0x404D55B0`; there is no table slot, task descriptor, function-pointer store, `MOVW/MOVT`
construction or `ADR` anywhere in the slice.

---

## 4. (c) The caller chain and per-arm classification

### 4.1 The chain (all links inside the APP slice)

```
devInitPrimary 0x4001CD00                      (sole caller 0x400035E8 in sysAppInit's common pre-block)
  0x4001CDA4  ldrb [0x40E4AE5D] (the T-160 boot byte) ; beq 0x4001CDFC when 0
  byte == 0  -> 0x4001CDFC ... 0x4001CE9C  BL 0x400DFE10     <-- host task init
  byte != 0  -> 0x4001CDA8 "Low power on" block ... 0x4001CDF4 pop {r4,r5,r6,lr}
                0x4001CDF8  b 0x404077A8                     <-- leaves devInitPrimary
0x400DFE10  push {r4,r5,r6,lr}                          (called only from 0x4001CE9C)
  0x400DFE34  mov r5,#0x10 ; 0x400DFE40 str r5,[sp,#8] ; 0x400DFE48 BL 0x4006993C (queue 1)
  0x400DFE58  r2 = 0x400DFD78 ; 0x400DFE60 r0 = "host" ; 0x400DFE64 BL 0x4000C420 (thread create)
App_Main message loop 0x400DEFD0  BL 0x40402574 ; b 0x400DEFD0
0x40402574  pump wrapper
  0x4040259C  BL 0x4006F34C (receive, queue 1) ; 0x404025F8 BL 0x40400D50 (dequeued word0)
0x40400D50  central message dispatcher
  0x40400DA0  cmp r0,#0x10 ; 0x40400DA4 bne default ; 0x40400DA8 b 0x40400F84
  0x40400F84  "*** SP5K_MSG_HOST_TASK_INIT: %d ms" ... 0x40401264 BL 0x40517454
0x40517454  ProcessPowerOnEvent
  0x40517484/88  movw #0x1008 ; strh #1 -> [+0x1008]      (state word := 1)
  0x4051790C/10  mov r0,#0xF2000000 ; BL 0x4006F330       (post, queue 1)
0x40400D50 default (no compare matches 0xF2000000)
  0x404024AC..0x404024E0  BL 0x404DB31C                    (source router)
0x404DB31C  source router
  0x404DB324/28  movw #0x1008 ; ldrh [+0x1008] ; 0x404DB32C and #0xF000
  source nibble 0 -> 0x404DB398  b 0x404D51B0
0x404D51B0  UI dispatcher (no compare matches 0xF2000000)
  shared default 0x404D5598: cmp [state],#1 ; beq 0x404D55AC ; pop {r4,r5,r6,lr}
  0x404D55B0  b 0x40517B18
0x40517B18  add r0,#0x0E000000 -> 0 -> case 0 0x405180F0
  gate 1 0x405181B0 tst [ctx].byte0,#1 ; gate 2 0x405181C0 ldrb [+0x101D],#0
  0x405181D8  BL sp5kUsbModeSet(4) ; 0x405181E0 BL sp5kUsbStart(1)
```

### 4.2 Link grades

| # | Link | Grade | Evidence |
|---|---|---|---|
| L1 | `sysAppInit` 0x400035E8 → `devInitPrimary` | **DIRECT** | unique branch site; T-160 C12 places it in the common pre-block |
| L2 | `devInitPrimary` 0x4001CE9C → host-task-init 0x400DFE10 | **DIRECT** | `EB030BDB` at 0x4001CE9C |
| L3 | msg 0x10 stored + sent on queue 1 | **DIRECT** | `mov r5,#0x10` (0x400DFE34), `str r5,[sp,#8]` (0x400DFE40), `r0=1` for the send (0x400DFE3C) |
| L4 | queue 1 send ↔ queue 1 receive (same primitive pair) | **DIRECT** | 0x4006F330 does `r0=1; BL 0x4006993C`; 0x4006F34C does `r0=1; BL 0x40069A48` |
| L5 | App_Main loop → pump wrapper → dispatcher | **DIRECT** | 0x400DEFD0 `BL 0x40402574` + `b` back; 0x4040259C receive; 0x404025F8 `BL 0x40400D50` |
| L6 | dispatcher case `r0 == 0x10` → 0x40400F84 → `BL 0x40517454` | **DIRECT** | immediate compare + case string |
| L7 | ProcessPowerOnEvent sets state=1 and posts 0xF2000000 | **DIRECT** | 0x40517488 `strh #1`; 0x4051790C `mov r0,#0xF2000000`; 0x40517910 post |
| L8 | 0xF2000000 has no compare-tree match → default path | **DIRECT + scoped negative** | no `cmp` immediate and no literal equals it anywhere (T173-C2g) |
| L9 | state nibble 0 → UI dispatcher | **INDIRECT-RESOLVED** | `and #0xF000` then a tail-branch table keyed on the nibble; the value 1 gives nibble 0 → `0x404DB398` |
| L10 | UI dispatcher default, state == 1 → 0x40517B18 | **DIRECT** | `cmp r3,#1` / `beq` / `pop lr` / `b` |
| L11 | entry → case 0 → `ModeSet(4)`/`Start(1)` | **DIRECT** | arithmetic + table + the two BL words |
| L12 | the runtime value of the state word and both gates at the moment case 0 runs | **UNKNOWN (runtime)** | not claimed; see §6 |

No link is inferred from source order: every step is a verified branch/call word, and the two
message sends are matched to the receive primitive by the same hard-coded queue id.

### 4.3 Per-arm classification

`devInitPrimary` is called from the **common** pre-block (both arms, T-160 C12), but the
host-task-init call sits after a branch on the boot byte:

* `0x4001CD9C` `ldrb r3,[r5,#0xD]` with `r5 = 0x40E4AE50` → **`[0x40E4AE5D]`**, the T-160 boot
  byte;
* `0x4001CDA4` `beq 0x4001CDFC` → the **byte == 0** path continues at 0x4001CDFC and reaches the
  call at 0x4001CE9C;
* the **byte != 0** path falls into the `"\n Low power on\n"` block, calls the disk enumeration
  `0x4001C918`, then restores the frame (`add sp,#0x10`; `pop {r4,r5,r6,lr}`) and tail-calls
  `0x404077A8` — it **leaves `devInitPrimary` before the host-init block**;
* no branch inside `[0x4001CD00,0x4001CEB8)` jumps over `0x4001CE9C` (checked: zero local
  forward branches across it).

| Arm | Boot byte | Host-task-init → chain | Basis |
|---|---|---|---|
| full `appInit` | `[0x40E4AE5D] == 0` | **runs** (DIRECT) | branch direction + no bypass + tail call |
| short/mount | `[0x40E4AE5D] != 0` | **this route does not run** | frame-restoring tail call at 0x4001CDF8 |

**Alternate producers (important).** Nine further sites post `0xF2000000` and each stamps
`[+0x1008] = 1` immediately before posting — so the `state == 1` edge is a *shared
state-transition event*, not exclusive to `ProcessPowerOnEvent`
(`0x4047AC6C`, `0x4047EE40`, `0x4047F1E4`, `0x4047F43C`, `0x4047FC20`, `0x404801F4`,
`0x4048063C`, `0x404827E8`, `0x4048322C`). They change two things:

1. the dispatcher entry is reachable from more than the boot route, so
   **PASS-boot-reachable is only strengthened**;
2. they are UI state-machine sites whose own boot reachability and arm membership were **not**
   traced here (their containing functions have zero indexed callers; they look like case
   bodies of another dispatcher). Therefore **the `byte == 1` arm's reachability of this
   function remains OPEN** — this task closes the `byte == 0` arm, not the mount arm.

Scope of the arm negative: it is about *this function's* entry route. It says nothing about
`usbModeSet(4)` being called from `clbt`/`sys`/`DPC` (T-159's L4 shell route), which is
independently reachable on both arms through the shell dispatcher.

---

## 5. (d) Flag decode — offsets, values, gates, writer correspondence

Two different structures are involved, and conflating them would be an error:

| Field | Base | Offset | Persistence |
|---|---|---|---|
| `FgUsbMode` | `0x40E4DF02` (`CalibData`) | `+0x6A` (u16) | **persisted** in `A:\RO_RES\COLDDATA.BIN` (0x400 B) |
| `FgBootType` | `0x40E4DF02` | `+0x68` (u16) | **persisted** |
| state word (message/state) | `0x40E65950` | `+0x1008` (u16) | RAM only |
| **derived "mode-4 skip" byte** | `0x40E65950` | **`+0x101D`** (u8) | RAM only, re-derived each boot |
| mode-context flag byte | `[0x40D6D014]` | `+0` bit 0 | RAM only |

The routine does **not** read `+0x6A`/`+0x68` directly: case 0 reads the *derived* byte at
`[0x40E65950+0x101D]` (gate 2) and the mode-context bit (gate 1). The derivation is:

```
0x40125284:  r0 = 1                                   unless (ldrh[CalibData+0x6A] & 0xF) == 8
             (also copies bit 8 of +0x6A to [0x40E7AE50])
derive:      derived = (1 - r0) clamped at 0          i.e. derived = 1  iff (+0x6A & 0xF) == 8
writers:     0x405174C0 (ProcessPowerOnEvent) and 0x405180B8 (dispatcher case 35 = 0xF2000023)
```

`0x4012526C` (the `+0x68` getter, `1 iff bit 3 clear`) feeds `[0x40E6BC10+0xC]` and the
`0x40E6BC10` mode-flag block, **not** the `ModeSet(4)` gate.

### 5.1 The two gates on `ModeSet(4)` + `UsbStart(1)` (case 0)

```
0x405181A4  r3 = [[0x40D6D014]]            (dereference the pointer)
0x405181AC  r3 = byte[r3]                  (mode-context flags)
0x405181B0  tst r3,#1 ; 0x405181B4 beq skip    GATE 1: bit 0 must be 1
0x405181B8  r2 = 0x40E65950
0x405181C0  r3 = byte[r2+0x101D] ; cmp #0 ; bne skip    GATE 2: derived byte must be 0
0x405181D8  bl sp5kUsbModeSet(4)
0x405181E0  bl sp5kUsbStart(1)
```

`GATE 1` is a shadow of **`P = 0x1000517A.0`** (the USB attach status, F62): the only setter
found is `0x400DF55C` (`ldrb; orr #1; strb`) inside `FUN_400DF530`, whose sole caller is
`App_PreBootProc` (`0x400DF618`) at `0x400DF6A8`. `0x40123D44` (`ldrb [0x10005000+0x17A]; and
#1`) is the source; the companion "clear" path calls `0x40123C0C`, which is a `mov r0,#0;
bx lr` stub in this build, so the shadow is not cleared by that function.

`GATE 2` reproduces T-159's reading exactly: the `ModeSet(4)` block runs iff the derived byte
is 0.

### 5.2 Writer correspondence, re-verified

| Command | Site | Store | Value |
|---|---|---|---|
| `sys 37 <n>` | `0x40673CDC` → save `0x40125E4C(0x400)` at `0x40673CF8` | `strh r1,[r5,#0x6A]` | `n` (u16) |
| `clbt boottype <0\|1>` | `0x40523010` | `strh r3,[r4,#0x68]` | `0 → 4`, else `0x18` |
| `clbt usbmode <0\|1>` | `0x4052309C` | `strh r3,[r4,#0x6A]` | `0 → 4`, else `0x18` |
| `DPC <0\|1>` | `0x4051D50C–524` | `strh r3,[r5,#0x6A]` | `bic #0xF`; `0 → |8`, `1 → |4` |

### 5.3 Value table — does a persisted value arm the next power-on?

| `+0x6A` value | Source | `+0x6A & 0xF` | derived `+0x101D` | `ModeSet(4)` if gate 1 is 1 |
|---|---|---|---|---|
| `0x0004` | `sys 37 4`, `clbt usbmode 0`, `DPC 0` | 4 | **0** | **eligible** |
| `0x0018` | `clbt usbmode 1` | 8 | 1 | skipped |
| `0x0008` | `DPC 1` | 8 | 1 | skipped |
| `0x0014` | `sys 37 0x14` | 4 | 0 | eligible |
| `0x0C` | `sys 37 0x0C` | 0xC | 0 | eligible |
| `0xFF04` | `sys 37 0xFF04` | 4 | 0 | eligible |

**Answer to (d).** The persisted field that matters is `+0x6A` (not `+0x68`). A host-composed
`sys 37 4` — reachable through the shell dispatcher the EUC lane reaches (F63 class) — would set
`+0x6A = 4`, the derived byte would be 0 on the next power-on, and gate 2 would then permit the
mode-4 personality. Gate 1 must *also* be 1, i.e. `P == 1` sampled by `App_PreBootProc`. **That
is a runtime conjunction and is not claimed here** (see §7).

`+0x101D` has five writers under the `movw #0x101D` scope — `0x405174B8`,
`0x405180B4`, `0x404D4E78`, `0x404D53C8`, `0x4051D604` — and 21 reader sites, i.e. the byte is a
shared "mode-4 skip" flag used by the USB handlers and the shell (`sys` reads it at
`0x40673C88`), not a private local.

---

## 6. Verdict per the fork

**PASS-boot-reachable.** Named chain and arm:

> APP boot → `sysAppInit` common pre-block → `devInitPrimary` → **`byte == 0`** normal block →
> `BL 0x400DFE10` (host task init) → `post msg 0x10 on queue 1` → `App_Main` pump → central
> dispatcher case `0x10` → `ProcessPowerOnEvent` → `state word := 1`, `post 0xF2000000` →
> dispatcher default → source router (source 0) → UI dispatcher default → `b 0x40517B18` →
> case 0 → gates → `sp5kUsbModeSet(4)` + `sp5kUsbStart(1)`.

An operator-free first-mode-set candidate therefore **exists**, for the `byte == 0` arm, and
the persisted `+0x6A` value is its mode selector. For the `byte == 1` (mount) arm this route is
**not** taken; whether one of the nine UI producers supplies it there is **INCONCLUSIVE**
(missing fact: the arm membership of those producers).

---

## 7. Scoped negatives, blind spots, and what would change the picture

**Negatives (scope stated):**

* In the whole APP slice, the only executable reference to `[0x40517B18,0x40518588)` from
  outside that range is the branch at `0x404D55B0` (A32 `B`/`BL`/`BLX(imm)` census, all aligned
  words). No literal, table slot, descriptor, `MOVW/MOVT` pair or `ADR` targets either anchor.
  *Blind spots:* computed `pc`/`bx` targets with arithmetic bases, relocation applied at load
  time, another instruction set entered without a pointer, and **other images** (the UPD and
  the Linux side were not opened).
* No `cmp`/`cmn` immediate and no aligned literal word equals `0xF2000000`, so no dispatcher
  compare-tree can case-match it. *Blind spots:* a comparison against a register base plus a
  small offset (not observed in the two dispatchers, whose trees were read directly).
* No literal reference to the boot byte `0x40E4AE5D` anywhere in the chain nodes
  (`App_Main`, host-task init, both dispatchers, the source router, `ProcessPowerOnEvent`, the
  power-on dispatcher). *Blind spots:* indirect reads via a computed base, and the boot byte's
  consumers outside this region (T-157/T-160's gate evaluator is one).
* Message `0x10` has exactly one producer among the 36 queue-send sites, and none of the seven
  direct `0x40400D50` callers passes `0x10`. *Blind spots:* a message id computed into a buffer
  at run time; a caller in another image.

**Runtime facts, deliberately not claimed:** the value of `P` at the pre-boot sample; whether a
given retail power-on satisfies both gates simultaneously (`P == 1` at `App_PreBootProc`, and
`+0x6A & 0xF != 8`); whether `ProcessPowerOnEvent`'s post is dequeued before anything else
rewrites `+0x1008`. T-157/T-160 establish that `P` is *necessary* for the `byte == 1` arm, so
`P == 1` and `byte == 0` are in tension; resolving that tension is a runtime question (cable
timing), not a static one.

**Corrections to prior reports (for the lead to record; not applied here):**

1. T-159/T-167: the routine's **entry is `0x40517B18`**, not `0x40517B1C` (which is its `push`).
   All byte-level claims in both reports reproduce.
2. T-167's "no direct `B`/`BL` caller anywhere in the slice — the trigger is genuinely
   unresolved" is **superseded**: there is exactly one, at `0x404D55B0`, and the entry is
   boot-reachable via the message-0x10 chain above.
3. The function is a 36-case message dispatcher on `0xF2000000+n`, not a "power-on routine"
   with a single purpose; the `ModeSet(4)` block is one arm (case 0) of that dispatcher.

---

## 8. Single best next experiment

**Question:** are the nine alternate `0xF2000000` producers (the `state := 1` UI transitions)
reachable in the `byte == 1` arm before/without the console?

**Method (offline, ~2–3 h):** resolve the dispatcher that owns the nine case bodies
(`FUN_4047AA98`, `FUN_4047EC4C`, … are case bodies with zero indexed callers), build its
table→case map, then trace that dispatcher's entry to a task/queue with the same
branch+literal census used here, and intersect the result with the byte==1 init set from
T-160. Stop at the first layer that is arm-conditional.

**Why it decides:** if one of those producers runs in the `byte == 1` arm, the COLDDATA flag
becomes an operator-free first-mode-set candidate for the mount arm too, and T-168's sequencing
gap closes on this path. If all nine are post-boot UI transitions reached only after `START_MAIN`,
the mount arm's entry picture consolidates on the console/EUC candidates and this question is
closed cleanly.

---

## 9. Reproduction

```
python3 scripts/disassembly/t173_colddata_trigger.py          # 41 checks, 0 FAIL
python3 scripts/disassembly/t173_colddata_trigger.py --json   # machine-readable
```

The script verifies the slice SHA-256 through `xhalf.load_slice` before the first query (a
mismatch aborts with exit 1), imports the shared decoders, and prints the evidence for every
assertion. It does not write to the repository, the index or the firmware.

### Key addresses (all VAs under the PROVISIONAL `va = 0x40000000 + offset` convention)

| VA | Role |
|---|---|
| `0x40517B18` | dispatcher entry (`add r0,#0x0E000000`) |
| `0x40517B1C` | `push {r4,r5,r6,lr}` (address named by T-159/T-167) |
| `0x40517B2C` | jump table base, 36 slots |
| `0x405180F0` | case 0 (`0xF2000000`, START_MAIN) |
| `0x405181B0` / `0x405181C0` | gate 1 (`[[0x40D6D014]].bit0`) / gate 2 (`[+0x101D] == 0`) |
| `0x405181D8` / `0x405181E0` | `sp5kUsbModeSet(4)` / `sp5kUsbStart(1)` |
| `0x405180A4` | case 35 (`0xF2000023`), writes the derived byte |
| `0x404D55B0` | the sole static reference (`b 0x40517B18`) |
| `0x404D51B0` | UI dispatcher whose default owns that branch |
| `0x404DB31C` | message-source router (`[+0x1008] & 0xF000`) |
| `0x40400D50` | central message dispatcher |
| `0x40517454` | `ProcessPowerOnEvent` (state := 1, posts `0xF2000000`) |
| `0x4001CD00` | `devInitPrimary` (boot-byte branch; byte==0 reaches the host init) |
| `0x400DFE10` | host task init (posts msg `0x10`, creates the `"host"` thread) |
| `0x40125284` / `0x4012526C` | `+0x6A` / `+0x68` getters |
| `0x40123D44` | `P` reader (`[0x1000517A] & 1`) |
