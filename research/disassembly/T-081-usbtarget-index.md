# T-081 — Is the USBTARGET handler index provably 0 when the loader runs?

**Task:** T-081 (fresh investigator). One bounded question from Finding #44's last
open qualifier: the queue-1 type-10 consumer resolves its handler through
`*(0x40FC7B78 + 4·idx + 0x2C)` with `idx = byte[0x40FC7B78+0x14]`. T-076 §7.2 and
T-077 §7.2 left `idx` as a runtime value "computed at `0x4038D700`". This task
resolves that computation, maps every registered handler to a mode, and grades
whether `idx==0` is guaranteed, conditional, or merely possible during the
loader's `0x4F1..0x4F7` operation.

**Mode:** offline, read-only static analysis of the approved APP slice. No
execution/emulation, no device/USB interaction, no network, no extraction.
`firmware/original/` untouched. **REA not used** (no target opened). Capstone
5.0.7 is used only to *print* disassembly; every asserted operand is re-derived
from the raw little-endian word by my own decoders in
`scripts/disassembly/t081_lib.py`, which does **not** import `t076_*`.
**Notion:** read-only (Notion MCP not consulted for writes; T-081's task text was
supplied in the delegation and is treated as scope, not authority).
**Outputs:** this file + `scripts/disassembly/t081_{lib,modes,dispatch,verify}.py`.

## Verdict

| # | Question | Verdict |
|---|---|---|
| 1 | How is the index computed? | **PASS** — fully resolved: `idx = map[mode]`, `map = FF 03 01 02 00 01 04` at `0x40B74837` |
| 2 | Guaranteed / conditional / possible? | **CONDITIONAL, and the condition is *entailed by the loader running*** — `idx==0` ⟺ the last successful `sp5kUsbModeSet` argument was **4**; only mode 4 maps to 0. But the state machine exists only in slot 0, so any execution of the boot body implies `idx==0` at that dispatch. |
| 3 | Does the loader-mode handler provably equal slot 0's `0x401E1280`? | **PASS** — yes in mode 4; in every other mode queue 1 is consumed by a *different* handler that cannot touch the loader state byte |
| 4 | Static constraint on the alternate-event race (types 7/12 at state 6)? | **NO new constraint.** The index dimension only *confines* the race to personality 4. Producers are USB driver callbacks (host/bus-driven). |
| 5 | Exact runtime dependency if index is runtime-selected | **Named:** USB personality selection — `SP5K_USB_MODE_APITEST` / "Ready for Usb Boot" paths, 13 immediate `sp5kUsbModeSet(4)` sites + 1 argument-passing tail site |

**Bottom line for Finding #44:** the runtime-index qualifier is genuine — the index
is not a compile-time constant — but it is **not an independent risk to the ordering
edge**. The edge says "the state-6 boot body runs inside the queue-1 type-10
consumer". If that body runs at all, the dispatch must have read slot 0
(`0x401E1280`), because (i) slot 0 is the only registration that installs
`0x401E1280`, (ii) `0x401E1280` occurs exactly once in the image, (iii) `0x401E1F40`
occurs exactly once (the state-6 jump-table entry), and (iv) the state byte
`0x40D79B21` — the only way to reach `0x401E1F40` — is referenced **only** inside
`[0x401E1234,0x401E1F1C)`, i.e. only inside the two functions registered at slot 0.
So `idx==0` is a *necessary precondition of the loader's own operation*, not a
silent third-party assumption. Where the qualifier does bite is attribution: the
same slot-0 handler serves the vendor **APITEST** personality as well as USB boot,
so "the loader ran" must be distinguished from "the API-test protocol ran" by the
`0x4F1..0x4F7` opcodes, not by the index.

## 0. Input, provenance, tool settings

| Item | Value | Verified |
|---|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (`rb`) | yes |
| Size | 14,910,464 B (`0xE38400`) | recomputed |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | `hashlib.sha256` on load, aborts on mismatch |
| Mapping | `f = VA − 0x40000000`, `orig(APP) = f + 0x8FE3D20` | **PROVISIONAL** T-042 link mapping; all VAs below on this mapping; no physical claim |
| Tools | Python 3, Capstone 5.0.7 (`CS_ARCH_ARM/CS_MODE_ARM`) for printing only; all operands from `t081_lib` field decoders | `python3 scripts/disassembly/t081_lib.py` → 14 checks, exit 0; `t081_verify.py` → **64 checks, 0 failures, exit 0**; `t081_dispatch.py` → exit 0 |

All ranges **end-exclusive** `[start,end)`:

| Region | VA `[start,end)` | f `[start,end)` | orig(APP) `[start,end)` |
|---|---|---|---|
| Index setter `0x401B9FCC` | `[0x401B9FCC,0x401BA008)` | `[0x1B9FCC,0x1BA008)` | `[0x919DCEC,0x919DD28)` |
| Index getter `0x401BA020` | `[0x401BA020,0x401BA02C)` | `[0x1BA020,0x1BA02C)` | `[0x919DD40,0x919DD4C)` |
| Per-target flag fn `0x401BA32C` | `[0x401BA32C,0x401BA368)` | `[0x1BA32C,0x1BA368)` | `[0x919E04C,0x919E088)` |
| Dispatch stub `0x401BA0AC` | `[0x401BA0AC,0x401BA0C0)` | `[0x1BA0AC,0x1BA0C0)` | `[0x919DDCC,0x919DDE0)` |
| Type table (20 words) | `[0x401BA048,0x401BA098)` | `[0x1BA048,0x1BA098)` | `[0x919DD68,0x919DDB8)` |
| Registrar `0x401BA258` | `[0x401BA258,0x401BA290)` | `[0x1BA258,0x1BA290)` | `[0x919DF78,0x919DFB0)` |
| Mode setter `0x4038D6D0` | `[0x4038D6D0,0x4038D754)` | `[0x38D6D0,0x38D754)` | `[0x93713F0,0x9371474)` |
| Mode→idx map (7 B) | `[0x40B74837,0x40B7483E)` | `[0xB74837,0xB7483E)` | `[0x9B58557,0x9B5855E)` |
| USB start/stop `0x4038D764` | `[0x4038D764,0x4038D98C)` | `[0x38D764,0x38D98C)` | `[0x9371484,0x93716AC)` |
| Registration init block | `[0x400F8888,0x400F889C)` | `[0xF8888,0xF889C)` | `[0x90DC5A8,0x90DC5BC)` |
| Init fn start `0x400F86F4` | `[0x400F86F4,0x400F889C)` | `[0xF86F4,0xF889C)` | `[0x90DC414,0x90DC5BC)` |
| Mode-init stub table | `[0x40234A7C,0x40234A90)` | `[0x234A7C,0x234A90)` | `[0x921879C,0x92187B0)` |
| Idx-0 wrapper `0x401E2104` | `[0x401E2104,0x401E2138)` | `[0x1E2104,0x1E2138)` | `[0x91C5E24,0x91C5E58)` |
| Personality dispatcher arith | `[0x405234C8,0x405234E4)` | `[0x5234C8,0x5234E4)` | `[0x95071E8,0x9507204)` |
| Personality table (6 words) | `[0x405234E8,0x40523500)` | `[0x5234E8,0x523500)` | `[0x9507208,0x9507220)` |
| USB driver callback table | `[0x401E06CC,0x401E0710)` | `[0x1E06CC,0x1E0710)` | `[0x91C43EC,0x91C4430)` |
| State machine `0x401E1280` | `[0x401E1280,0x401E12C0)` | `[0x1E1280,0x1E12C0)` | `[0x91C4FA0,0x91C4FE0)` |
| State-3 body / op dispatch | `[0x401E19C4,0x401E1F18)` | `[0x1E19C4,0x1E1F18)` | `[0x91C56E4,0x91C5C38)` |
| Op jump table (7 words) | `[0x401E1B60,0x401E1B7C)` | `[0x1E1B60,0x1E1B7C)` | `[0x91C5880,0x91C589C)` |
| Boot body `0x401E1F40` | `[0x401E1F40,0x401E1FE4)` | `[0x1E1F40,0x1E1FE4)` | `[0x91C5C60,0x91C5D04)` |

## 1. The index write chain, mechanically

`idx` is a **persistent, stateful byte**, not a derived value. Three functions form
the whole chain.

### 1.1 `0x401B9FCC` — the only writer

```
401B9FCC  E3500004  cmp r0,#4                ; bound check -- LOG-ONLY (see below)
401B9FD0  E92D4038  push {r3,r4,r5,lr}
401B9FD4  E1A04000  mov r4,r0                ; r4 = new idx
401B9FD8  E1A05001  mov r5,r1                ; r5 = arg2 (forwarded)
401B9FDC  9A000004  bls 0x401B9FF4           ; in range -> apply directly
401B9FE0  ...       ldr r0,"Err" / ldr r1,"usb_target.c" / mov r2,#0x7b / ldr r3,log
401B9FF0  E12FFF33  blx r3                   ; out of range -> log ...
401B9FF4  E59F301C  ldr r3,=0x40FC7B78       ; ... and FALL THROUGH (no branch)
401B9FF8  E1A00005  mov r0,r5
401B9FFC  E5C34014  strb r4,[r3,#0x14]       ; *** ACTIVE INDEX ***
401BA000  E59F3014  ldr r3,=0x401B94DC
401BA004  E12FFF33  blx r3                   ; per-target hardware apply
401BA008  E8BD8038  pop {r3,r4,r5,pc}
```

**Correction to my own first read (mechanical, consequential):** the
`cmp r0,#4 / bls` is **not** a reject. `bls` jumps *over* the log block to
`0x401B9FF4`, and the log block ends in a call followed by the same `0x401B9FF4`
— there is **no branch** after the log, so the out-of-range path also stores. The
setter does **not** clamp the index; index integrity is entirely the caller's job.
`0x4038D6D0` does perform that job — for `mode<1 || mode>7` it logs
`SP5K_ERR_USB_PARAM_ERR` and returns 4 (`0x4038D6FC mov r0,#4; 0x4038D700 b
0x4038D750`) **without** calling the setter, so the `0xFF` map entry for mode 0 is
never stored. Consequence: for every reachable mode 1..6 the stored index is one
of `{3,1,2,0,1,4}`, all in bounds; the residual out-of-range route is mode 7
(§1.2).

`0x401B94DC` (the post-set "apply") writes USBC register shadows
(`0x40D77E14` block, `0xFFFFF44C`-relative aliases at `0x40D79E0C`) and
`strb r0,[0x40FC79B8+0x2C]`; it does **not** reference `0x40FC7B78+0x14` or the
loader state byte — checked by literal scan (`t081_verify.py`, §G/E).

**Writer census (scoped):** of 5,684 byte-stores with immediate offset `0x14` in
the slice, exactly **one** has a base register provably loaded with
`0x40FC7B78` in the preceding 12 words: `0x401B9FFC`. No word/halfword store to
`[base+0x14]` has a provable base. Scope: this excludes stores whose base arrives
in a register from a caller or a computed pointer; that blind spot is stated, not
papered over. (T-076 §5 reached the same conclusion by a different method; the
census here is independent and adds the non-vacuity count.)

**Caller:** `bl 0x401B9FCC` occurs exactly once in the slice — `0x4038D738`.

### 1.2 `0x4038D6D0` — mode → index mapper (`sp5kUsbModeSet`)

```
4038D6D0  E92D4013  push {r0,r1,r4,lr}
4038D6D4  E3A02007  mov r2,#7
4038D6D8  E1A04000  mov r4,r0                ; r4 = mode
4038D6DC  E59F1070  ldr r1,=0x40B74837      ; map source (7 bytes)
4038D6E0  E1A0000D  mov r0,sp
4038D6E4  EBF1ED28  bl 0x40008B8C            ; memcpy(sp, 0x40B74837, 7)
4038D6E8  E2443001  sub r3,r4,#1
4038D6EC  E3530006  cmp r3,#6
4038D6F0  9A000003  bls 0x4038D704           ; accept mode 1..7 ; else log "SP5K_ERR_USB_PARAM_ERR", return 4
...
4038D720  E28D2008  add r2,sp,#8
4038D724  E0823004  add r3,r2,r4
4038D728  E5530008  ldrb r0,[r3,#-8]         ; r0 = byte[sp + mode]  = map[mode]
4038D72C  E2543004  subs r3,r4,#4
4038D730  E2731000  rsbs r1,r3,#0
4038D734  E0B11003  adcs r1,r1,r3            ; r1 = (mode == 4) ? 1 : 0
4038D738  EBF8B223  bl 0x401B9FCC            ; set_active_target(map[mode], mode==4)
4038D73C  E2542005  subs r2,r4,#5
4038D740  E2720000  rsbs r0,r2,#0
4038D744  E0B00002  adcs r0,r0,r2            ; r0 = (mode == 5) ? 1 : 0
4038D748  EBF8B2F7  bl 0x401BA32C            ; per-target flag byte [base+0x90] := flag
4038D74C  E3A00000  mov r0,#0
4038D750  E8BD801C  pop {r2,r3,r4,pc}
```

Corroboration of the function's role (independent of `t081_dispatch.py`): the
sibling entry `0x4031D548` logs `[sp5kUsbModeSet] mode: %d` (`0x40B57C2D`) with the
argument it is about to pass, then tail-branches to `0x4038D6D0`.

**The map** at `0x40B74837` (7 bytes): `FF 03 01 02 00 01 04`

| mode | 0 | 1 | 2 | 3 | **4** | 5 | 6 |
|---|---|---|---|---|---|---|---|
| USB personality name | (invalid) | PCCAM | MSDC | SIDC | **APITEST / USB boot** | MULTI | MULTI |
| map → idx | `0xFF` (never stored: mode 0 is rejected by `0x4038D6D0`) | 3 | 1 | 2 | **0** | 1 | 4 |

**Exactly one mode maps to 0: mode 4.** Mode 0 maps to `0xFF`, but mode 0 (like
every value outside 1..7) is rejected by `0x4038D6D0` *before* the setter is
called, so `0xFF` is never stored. Mode 7 **is** accepted by the `1..7` range check
yet reads `sp+7`, one byte beyond the 7 bytes `memcpy` wrote (`sp+0..sp+6`), i.e.
the top byte of the saved `r1` — a latent vendor off-by-one that would store an
arbitrary index; **no mode-7 caller exists in the slice**, so it is unreachable and
recorded, not exploited.

**Call sites (31), mechanically classified** by a backward `r0` scan:

| argument | sites | examples |
|---|---|---|
| 1 (PCCAM) | 4 | `0x40523518`, `0x405E2E18` |
| 2 (MSDC) | 5 | `0x405235B8`, `0x40684D18` |
| 3 (SIDC) | 6 | `0x40523630`, `0x4038E098` |
| **4 (USB boot / APITEST)** | **13** | `0x4031D50C`, `0x404D4FEC`, `0x404D6200`, `0x404D68B4`, `0x404D7550`, `0x404D8804`, `0x404D9C7C`, `0x404DAAB4`, `0x405181D8`, `0x40523654`, `0x405C88F0`, `0x405DD6CC`, `0x406737A4` |
| 5 (MULTI) | 2 | `0x4031DB1C`, `0x4038E0A8` |
| caller-supplied | 1 | `0x4031D57C` (tail `b 0x4038D6D0` in `0x4031D548`) |
| **6** | **0** | slot 4 (`0x402E0EC4`) is unreachable by any immediate argument |

**9 of the 13** mode-4 sites (all seven in the `0x404Dxxxx` cluster, plus
`0x405181D8` and `0x405DD6CC`) use the identical idiom
`mov r0,#1 / bl 0x405CBB84 / mov r0,#4 / bl 0x4038D6D0` followed by
`mov r0,#1 / bl 0x4038D764` (USB start). The other four set mode 4 directly:
`0x4031D50C` (the `Ready for Usb Boot ..` routine), the APITEST arm
`0x40523654`, `0x405C88F0` (after a stop), and `0x406737A4` (after a log).
`0x405CBB84` passes `USBSTR.TXT` to a log call and is a mode-side-effect setter,
not an index writer.

### 1.3 Where the mode number comes from (personality selection)

`0x405234C8..0x405234E4` reads a personality id from `[r5+8]`, computes
`id−1`, bounds it `<=5` and does `ldrls pc,[pc,r3,lsl#2]` at `0x405234E0`, whose
table base is `0x405234E0+8 = 0x405234E8`. Table (6 words):
`0x40523500, 0x40523540, 0x405235C4, 0x4052363C, 0x40523668, 0x40523668`.

`t081_dispatch.py` recovers, per arm, the log string and the `sp5kUsbModeSet`
argument:

| personality | arm | log string (mechanically resolved) | `sp5kUsbModeSet` | idx | handler |
|---|---|---|---|---|---|
| 1 | `0x40523500` | `SP5K_USB_MODE_PCCAM!!` | 1 | 3 | `0x401BC540` |
| 2 | `0x40523540` | `SP5K_USB_MODE_MSDC!!` | 2 | 1 | `0x402E08F0` (`msdc/usb_msdc.c`) |
| 3 | `0x405235C4` | `SP5K_USB_MODE_SIDC!!` | 3 | 2 | `0x402E5D78` |
| **4** | `0x4052363C` | `SP5K_USB_MODE_APITEST!!` | **4** | **0** | **`0x401E1280`** (loader SM) |
| 5, 6 | `0x40523668` | `SP5K_USB_MODE_MULTI!!` | *(none)* | inherits | inherits |

The personality id equals the `sp5kUsbModeSet` argument for 1–4. The MULTI arm
(`0x40523668..0x40523674`) calls the USB start/stop function (`0x4038D764`) but
**not** the mode setter, so selecting personality 5/6 leaves the previously stored
index in force; mode 5 can still be set from two other sites (→ idx 1), and mode 6
has no immediate setter anywhere in the slice (→ slot 4 unreachable via a
constant). That is the clearest statement of the runtime dependency: the byte is
stateful, and only a later successful `sp5kUsbModeSet(4)` re-establishes 0.

## 2. Registration map: every slot is installed at boot, once, unconditionally

The registrar `0x401BA258` (`str r2,[r0,#0x2c]` at `0x401BA26C`, `r0 = base+4·idx`)
has six LDR-literal call sites. Mechanically resolved arguments:

| slot | registrar call site | `r0` (idx) | `r2` → `+0x2C` handler | note |
|---|---|---|---|---|
| **0** | `0x401E212C` (wrapper `0x401E2104`) | 0 | **`0x401E1280`** | loader state machine; `r1 = 0x401E122C` → `base[0]` abort fn |
| 1 | `0x402E0E64` | 1 | `0x402E08F0` | MCC/MSC handler |
| 2 | `0x402E6344` | 2 | `0x402E5D78` | SIDC handler |
| 2 | `0x402E64DC` | 2 | `0` | **clears** slot 2 (teardown); no analogue for slot 0 |
| 3 | `0x401BD034` | 3 | `0x401BC540` | PCCAM handler |
| 4 | `0x402E0F50` | 4 | `0x402E0EC4` | MULTI / sub-dispatcher |

All five *installs* are unconditional straight-line code:

```
400F8860  mov r0,#0
400F8864  bl 0x40234A38
...
400F8888  bl 0x40234A7C   -> b 0x402E0E34   ; registers idx 1
400F888C  bl 0x40234A80   -> b 0x401E2104   ; registers idx 0  (loader!)
400F8890  bl 0x40234A84   -> b 0x401BD000   ; registers idx 3
400F8894  mov r0,#0
400F8898  bl 0x40234A8C   -> ... -> 0x402E6314  ; registers idx 2 (+ other init)
```

`[0x400F8860,0x400F889C)` contains **no conditional branch** (asserted), so all
four calls execute on every run. The init function starts at `0x400F86F4` and is
called from `0x40003700`. Each callee (`0x402E0E34`, `0x401E2104`, `0x401BD000`,
`0x402E6314`) is also straight-line into its `blx ip` — no guard on "which mode".

**Consequence:** registration is *mode-independent and boot-global*; the mode only
selects which already-installed slot is read. The idx-0 registration is therefore
not "the loader path registering itself" — it happens whether or not USB boot is
ever used. `0x401E1280` occurs exactly once in the image, at the pool slot
`0x401E2138`, i.e. only this registration can ever install the loader handler.

Negative control (explicitly exercised): the PCCAM path registers slot 3 *in
addition* to selecting it (`0x40523510 bl 0x40234A84` then `0x40523518 mov r0,#1`),
which shows a mode can install a handler — and it installs **idx 3, never idx 0**
(`t081_verify.py` §E asserts all six `r0` values). A mode-change can therefore not
overwrite the loader slot; at most it can *deselect* it.

## 3. Q2 in full: is `idx==0` guaranteed, conditional, or merely possible?

**Not guaranteed by control flow.** There is no store of `#0` to `[0x40FC7B78+0x14]`
anywhere; the only store is `strb r4` with `r4 = map[mode]`, and `mode` is a runtime
argument at 31 sites (13 of them 4, the rest 1/2/3/5/argument). So a static reader
cannot conclude "idx==0" from the code alone.

**Not merely possible either.** The condition is not free-floating. Three facts
combine:

1. `0x401E1F40` (boot body) occurs exactly once: jump-table entry 4 of
   `0x401E1280` (`0x401E12B4`). I re-ran the aligned-dword census here; the wider
   class census (unaligned dword, `B`/`BL`, `BLX`-imm both `H`, `LDR`-literal,
   MOVW/MOVT, `ADR`, 4-aligned Thumb) is T-077 §4's, and I did not re-implement all
   of it.
2. `0x401E1280` occurs exactly once: the idx-0 registration pool (`0x401E2138`).
   Slots 1–4 hold different functions, none of which equals it.
3. The state byte `0x40D79B21` — the *only* selector that reaches `0x401E1F40` —
   has **11 LDR-literal references, all inside `[0x401E1234,0x401E1F1C)`**, i.e.
   only inside the two functions registered at slot 0 (`0x401E122C` as `base[0]`,
   `0x401E1280` as the type-10 handler). No reference exists in the bodies of the
   handlers registered at slots 1–4 (`0x402E08F0`, `0x402E5D78`, `0x401BC540`,
   `0x402E0EC4`). No MOVW/MOVT construction of the address exists either.

Therefore: **if `0x401E1F40` executes, the dispatch that reached it read slot 0, so
`idx==0` held at that dispatch.** The index is read *per message*, inside the stub
at `0x401BA0B0`, not cached — so the implication is "at that instant", which is
exactly what the ordering claim needs.

**Verdict wording:** `idx==0` is **CONDITIONAL** — the condition is "the USB
personality in force is 4 (vendor boot / APITEST), i.e. the last successful
`sp5kUsbModeSet` was 4" — and that condition is **entailed by the loader running**,
not an independent premise that could silently be false while the copy still
happens. The T-077 §8 qualifier "active `idx` … must also be 0" is therefore true
but, for the ordering edge, self-satisfying. What it *does* constrain is labelling:
slot 0 serves both USB-boot and the APITEST personality, so an observed `0x4F1/0x4F7`
flow must be attributed from the opcodes, not from "the vendor handler was active".

**Failure direction if the condition is false** (a mid-session personality change):
the completion event is routed to another slot's handler, the state machine never
sees it, and the boot body does not run. The protocol **stalls at state 6** — it
does not copy early. (Consistent with T-076 §7.4's queue-loss analysis.)

Loader opcode corroboration (light, not a re-derivation of T-070/T-076): the state-3
body dispatches `r6 = u16[0x40FD0D50+0x12]` via `sub r6,r6,#0x4F0; sub r6,r6,#1;
cmp r6,#6; ldrls pc,[pc,r6,lsl#2]` at `0x401E1B4C..0x401E1B58`, table
`[0x401E1B60,0x401E1B7C)`: `0x4F1→0x401E1B7C`, `0x4F2→0x401E1BA0`,
`0x4F3→0x401E1BB4`, `0x4F4→0x401E1CA8`, `0x4F5→0x401E1CE4`, `0x4F6→0x401E1DA8`,
`0x4F7→0x401E1D20`. All seven arms lie inside `[0x401E19C4,0x401E1F18)`, i.e.
inside the state-3 branch of the idx-0 handler. So "the `0x4F1/0x4F7` flow ran"
already implies `idx==0` at the arming dispatch.

## 4. Q3: could a different registered handler consume queue 1 in loader mode?

**No.** In mode 4 the stub reads `*(0x40FC7B78+4·0+0x2C)`, and slot 0 holds
`0x401E1280` from the single unconditional boot registration; no other registrar
call targets idx 0; no clear exists for slot 0 (only slot 2 is ever cleared, at
`0x402E64DC`). So queue-1 types 7/10/12 in mode 4 provably reach `0x401E1280`.

**But yes in every other mode**, and that is the correct discriminator:

| mode | idx | queue-1 consumer | can it advance the loader state machine? |
|---|---|---|---|
| 4 (APITEST / USB boot) | 0 | `0x401E1280` | **yes** — the only state-byte referencer |
| 1 (PCCAM) | 3 | `0x401BC540` | no |
| 2 (MSDC) | 1 | `0x402E08F0` | no |
| 3 (SIDC) | 2 | `0x402E5D78` | no |
| 6 (unreachable) | 4 | `0x402E0EC4` | no |

Scope: the "no" is a literal-reference negative over a 0x1000-byte window from each
handler entry (`t081_verify.py` §G),
plus the whole-image fact that all 11 state-byte references lie in
`[0x401E1234,0x401E1F1C)`. A computed pointer into the state byte inside another
handler is not excluded by a literal census (residual blind spot).

## 5. Q4: does any static evidence constrain the alternate-event race?

**No new constraint, and one useful narrowing.**

- **Narrowing:** the type-7/10/12 stub route only reaches the state machine when
  `idx==0` (mode 4). In any other personality the race cannot even be attempted.
- **No constraint on occurrence:** the producers are entries in the USB driver
  callback table at `0x401E06CC..0x401E0710`: type-7 `0x401DF6D0` (entry
  `0x401E06E8`, copies 12 bytes of event data), type-10 setup-notification
  `0x401DF95C` (entry `0x401E06F8`, gated by `[0x40FC7B8C]` for queue 1 vs 2),
  type-12 `0x401DFAA4` (entry `0x401E06F4`). Their invocation is decided by the USB
  device controller and the host, not by an APP-side gate. Nothing in the static
  image prevents a type-7/12 event from being queued while `state==6`.
- **Direction if it fires:** the boot body re-reads `+0x28/+0x2C/+0x3C` and ignores
  the message payload, so an early event runs the copy with whatever `pispBuf`
  holds. That remains unexcluded statically (T-076 §7.1 / T-077 §7.1 unchanged).
- **Corollary worth recording:** a *late* extra event after a completed copy would
  re-run the loader with stale operands; the state byte is not reset by the boot
  body (T-076 §5: only `0x401E1F2C` writes 2, on the state-4/5 reset path). Any
  statement about "one boot only" needs a post-boot state reset that I did not find.

## 6. Q5: the exact runtime dependency

> `[0x40FC7B78+0x14]` equals 0 **iff** the most recent successful
> `sp5kUsbModeSet` (`0x4038D6D0`) call had argument **4**, which selects the
> vendor boot / APITEST target. The argument is the USB personality id
> (`SP5K_USB_MODE_APITEST`, table arm `0x4052363C`) or the USB-boot entry
> (`0x4031D498`, log `Ready for Usb Boot ..`) / 11 further `0x405CBB84(1)`-idiom
> sites. Personalities 5/6 (MULTI) do not set an index at all and inherit the last
> one; mode 6 is never passed as an immediate in this slice, so slot 4's handler
> `0x402E0EC4` has no static selector here.

That is the dependency. It is a **software mode selection inside the APP**, driven
by whichever subsystem decides to enter USB boot / APITEST — not a compile-time
constant, and not (on this evidence) a direct USB `bRequest` value. Per the task's
stop rule, I stop here rather than resolve which upstream event performs the
selection.

## 7. Negative controls exercised (each can fail)

1. **A different mode must not overwrite slot 0.** PCCAM registers and selects idx 3
   (`0x40523510` / `0x40523518`); asserted that its registrar call passes `r0=3` and
   that `0x401E1280` appears nowhere else.
2. **The stub must re-read the index per message.** `0x401BA0B0 = E5D31014`
   (`ldrb r1,[r3,#0x14]`) and no cached index; asserted.
3. **The type table must not be uniformly the stub.** `table[7]=table[10]=table[12]=
   0x401BA0AC` while `table[9]≠table[10]` and `table[11]≠table[10]`.
4. **The state byte must be exclusive to slot 0's functions.** 11 references, all in
   `[0x401E1234,0x401E1F1C)`; none in the four other handler windows.
5. **Adjacent byte `0x40D79B20` is a distinct variable** (3 references), proving the
   census is address-exact rather than "nearby byte".
6. **`movw #0x4F1` sites exist but are unrelated** (`0x40091D60` = log line number,
   `0x406D1AB8` = an ioctl code); neither is in `0x401E1xxx`, so the loader's
   `0x4F1` is built by `sub #0x4F0 / sub #1`, not by `movw`.
7. **Mode 0 maps to 0xFF but never reaches the store**: `0x4038D6D0` logs and
   returns before `bl 0x401B9FCC` (`0x4038D6FC/0x4038D700`), asserted. The setter's
   own `cmp r0,#4` is explicitly asserted to be log-only (fall-through, no branch)
   so that "invalid mode leaves the previous index in force" is not overclaimed as
   clamping inside the setter.
8. **The registration sequence has no conditional branch** — asserted over
   `[0x400F8860,0x400F889C)`.

## 8. Tool defects caught in my own work (recorded, not hidden)

Same class as the defects T-077 §9 found in `t076_*`; all caught by self-tests or by
an assertion failing, and fixed before any claim above was written:

1. `is_mov_imm` tested bits `19:16` instead of the opcode field `24:21`, so `mov
   r0,#imm` never matched. Caught by the `0x401BA2D0` self-test.
2. `is_cmp_imm` had the identical field error. Caught by the `0x401B9FCC` assertion
   (first run) — a good example of why the verifier asserts words rather than
   trusting the decoder.
3. `is_blx_imm` wrongly required bit 24 (`H`) to be 1, so it counted only H=1 **1,398**
   words instead of the correct **2,723** (`cond==0xF`, bits `27:25 == 101`, both H).
   This is exactly the defect T-077 reported in `t076_lib`; I reproduced it
   independently before spotting it, which is why the class is worth recording.
4. `ldrb r0,[r3,#-8]` at `0x4038D728` was first asserted as offset `0xF8` with U=1;
   the actual encoding is `E5530008` = U=0/imm=8. The added
   `is_ldrb_imm_off(..., up=False)` helper now encodes the direction explicitly.
5. Test-side miscount: 12 vs 13 immediate mode-4 sites (I transcribed the printed
   list instead of counting it).
6. The backward `r0` walk initially used a 6-word budget and missed the idx-0
   wrapper's `mov r0,#0` at `0x401E210C` (8 words back) — widened to 12.
7. The personality-string finder first dereferenced the *pool slot address* instead
   of the pool slot's value, and matched `USBHIDE.TXT` for the APITEST arm; now it
   requires `ldr r0,=` plus a `SP5K_USB_MODE` substring.

## 9. Function index (this task's scope)

| Address | Tentative role | Evidence | Confidence | Xrefs |
|---|---|---|---|---|
| `0x401B9FCC` | `set_active_target(idx, flag)` — writes the active index byte | `cmp r0,#4`; `mov r4,r0`; `strb r4,[0x40FC7B78+0x14]`; apply-call | high | 1 caller (`0x4038D738`) |
| `0x401BA020` | `get_active_target()` | `ldrb r0,[r3,#0x14]`; `bx lr` | high | read-only helper |
| `0x401BA32C` | per-target flag setter (`[base+0x90]`, `[0x40FD0D0E]`) | `strb r4,[r3,#0x90]`; `strb r2,[0x40FD0D0E]` | medium | 1 caller (`0x4038D748`) |
| `0x4038D6D0` | `sp5kUsbModeSet(mode)` — map lookup + index write | `memcpy(7)` from `0x40B74837`; `ldrb [sp+mode]`; `bl 0x401B9FCC` | high | 31 sites |
| `0x4031D548` | generic `sp5kUsbModeSet` entry with log `[sp5kUsbModeSet] mode: %d` | string `0x40B57C2D`; tail `b 0x4038D6D0` | medium | via pointer table (`0x40DFC184`) |
| `0x4038D764` | USB target start/stop (`mode 0/1`) — **does not** set the index | branches on `get_active_target()`; calls `0x401E024C` on first start | medium | 59 sites |
| `0x400F86F4` | boot init: registers all handler slots + USB params | unconditional `bl` chain to the four stubs | medium | 1 caller (`0x40003700`) |
| `0x40234A7C..0x40234A90` | four `b <init-fn>` stubs (idx 1/0/3/+2-group) | consecutive `EA…` words | high | 1 caller each (init block) |
| `0x405234C8` | USB personality dispatcher (`[+8]−1`, 6-way) | `sub #1; cmp #5; ldrls pc` base `0x405234E8` | medium | event path |
| `0x40523500`…`0x40523668` | personality arms PCCAM/MSDC/SIDC/APITEST/MULTI | log strings; `sp5kUsbModeSet(n)` | high (for the argument) | 1 each |

Names are labels for the report; only the instruction evidence is claimed.

## 10. What remains unresolved

1. **Who selects the personality** (which upstream event/command drives
   `[r5+8]`), and whether any path can change it *during* a loader session. Not
   resolved (out of the bounded region). Consequence is bounded: a change yields a
   stall, not an early copy.
2. **The one argument-passing site** `0x4031D57C` (`0x4031D548`, reached through the
   pointer table at `0x40DFC184`): its caller's argument is not visible, so mode 6
   (slot 4) and arbitrary modes remain theoretically selectable there.
3. **Non-literal index writers.** The writer census is literal-base only; a store
   through a pointer obtained at runtime is not excluded.
4. **Post-boot state reset.** I did not find a reset of `0x40D79B21` after
   `0x401E1F40`; whether a second boot is possible needs its own check.
5. **Mode-7 off-by-one** (`sp+7` read past the 7-byte copy) is latently reachable
   from the argument-passing site; no in-image caller passes 7.

## 11. Handoff

- **Verdict:** `idx==0` is **CONDITIONAL** — condition = "USB personality 4
  (vendor boot / APITEST), i.e. last successful `sp5kUsbModeSet(4)`", the *only*
  mode whose map entry is 0 (`map = FF 03 01 02 00 01 04` at `0x40B74837`). The
  condition is **entailed by the loader running**, so Finding #44's ordering edge
  does not inherit a live `idx` risk — but any statement about the loader must not
  be attributed from "the vendor handler was active" alone, because the same slot
  also serves APITEST.
- **Corrections to prior wording:** T-076 §10's "whether the index-0 registration
  at `0x40234A80` is on the firmware-update path" is answered **no** — the
  registration is boot-global and unconditional (`0x400F888C` → `0x40234A80` →
  `0x401E2104`), independent of any USB mode. T-076/T-077's "idx is a runtime
  precondition" is refined to "runtime-selected, loader-implied".
- **Registration map (established):** slot 0 `0x401E1280` / slot 1 `0x402E08F0` /
  slot 2 `0x402E5D78` (clearable) / slot 3 `0x401BC540` / slot 4 `0x402E0EC4`, all
  installed at boot; mode 1→3, 2→1, 3→2, 4→0, 5→1, 6→4; MULTI (5/6) inherits.
- **Race assessment:** no new static constraint. The index dimension confines the
  race to personality 4; a mid-session mode change produces a stall, not an early
  copy.
- **Artifacts:** `research/disassembly/T-081-usbtarget-index.md`;
  `scripts/disassembly/t081_lib.py` (14 self-tests),
  `t081_modes.py` (31 call-site argument extraction),
  `t081_dispatch.py` (personality→mode→idx→handler),
  `t081_verify.py` (**64 checks / 0 failures**, exit 0).
- **Reproduce:**
  ```
  shasum -a 256 firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  python3 scripts/disassembly/t081_lib.py        # 14 checks, exit 0
  python3 scripts/disassembly/t081_modes.py      # mode map + 31 sites
  python3 scripts/disassembly/t081_dispatch.py   # personality table
  python3 scripts/disassembly/t081_verify.py     # 64 checks, 0 failures
  ```
- **What T-082 must re-derive** (if this is validated):
  1. From raw words: `0x4038D6DC` pool `0x40B74837`, 7-byte copy, `ldrb [r3,#-8]`
     with `r3 = sp+8+mode`, `bl 0x401B9FCC`, and the 7 map bytes `FF 03 01 02 00 01 04`.
  2. `0x401B9FCC`: `cmp r0,#4`, `mov r4,r0`, `strb r4,[r3,#0x14]`, single caller
     `0x4038D738`.
  3. The six registrar sites' `r0`/`r2` and that only idx 0 gets `0x401E1280`;
     `0x400F888C → 0x40234A80 → 0x401E2104` with no conditional branch in
     `[0x400F8860,0x400F889C)`.
  4. The 11 state-byte references and that all lie in `[0x401E1234,0x401E1F1C)`.
  5. The personality table at `0x405234E8` and that arm 4 (`0x4052363C`) calls
     `sp5kUsbModeSet(4)`, arm 5/6 does not call it at all.
