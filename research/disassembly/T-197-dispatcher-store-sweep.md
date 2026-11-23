# T-197 — dispatcher-wide store sweep: the composed-indirect-call primitive

**Task:** T-197 (Linear `XHF-352`). **Agent:** `disassembly-analyst`. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, Linear `XHF-13`); offline,
read-only static analysis. No device, no hardware, no network, no emulation, no writes under
`firmware/`. **The UPD slice was not opened.** No T-196 file was read or touched. Nothing here is
promoted — the lead owns canonical grades.

**Question (one, falsifiable).** T-195 (sealed @ `fda11ff`) resolved all 53 direct callers of the
message dispatcher `0x4038DDB0`; the remaining primitive question is **does ANY dispatcher case
install a caller-supplied pointer into a slot that is later loaded and `blx`/`bx`-called?**

**Answer: YES.** The dispatcher contains two composed indirect-call edges:

1. **Message ID `0x401` installs caller `r1` into `S2+0x20`** (`0x4038E18C`); the slot is loaded at
   `0x4038DD58` and `blx`-called at **`0x4038DD6C`**. **No direct caller of the 53 delivers ID
   `0x401`**, so the producer is a named non-direct residual (indirect/computed callers,
   other-core/IPC, other images).
2. The already-known **ID `0x200` → `S2+8`** edge (`0x4038E0E8`; `blx` at `0x4038D81C`/
   `0x4038D8F8`); its only in-slice direct producer passes a static in-image function entry
   (`0x405E6688`, T-195).

The other two caller-derived stores are **not** called: ID `0x103` → the in-image data word
`0x40E01288` (a delay parameter) and ID `0x104` → `S2+0x14` (a write-through data pointer).

---

## 0. Outcome

| Result | Value |
|---|---|
| Memory-writing instructions in `[0x4038DDB0,0x4038E204)` | **12** = 2 entry pushes + **10 body stores** (raw and Capstone agree) |
| Caller-value body stores (value = caller `r1`) | **4** — `0x4038DF6C`, `0x4038E01C`, `0x4038E0E8`, `0x4038E18C` |
| Their destinations | `0x40E01288` (in-image global), `S2+0x14`, `S2+8`, `S2+0x20` |
| Destinations later `blx`/`bx`-called | **2** — `S2+8` and **`S2+0x20`** |
| Direct producers of the called-slot messages | ID `0x200`: 1 (`0x405E67CC`, static r1); ID `0x401`: **0** |
| **Verdict (fork)** | **PASS-called-slot-found** |

**The primitive exists.** The S2+0x20 edge is a *caller-supplied pointer installed into a slot that
is later called*, with no direct in-slice producer; the S2+8 edge is the same mechanism with one
static direct producer. This is the opposite of T-195 §10's "PASS-no-called-slot" branch, so the
producers'/`blx` arc does **not** close at the dispatcher: the called-slot primitive is real, and the
only open link is *who delivers message `0x401`*.

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = `[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT` |
| Size / VA range | 14,910,464 B (`0xE38400`); `[0x40000000,0x40E38400)` under the **PROVISIONAL** mapping |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed by the script; hard exit 2 on mismatch |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (re-hashed; hard exit on mismatch) |
| Tools | Python 3.14.6; Capstone 5.0.7 (ARM/A32, little-endian, detail on); `scripts/analysis/xhalf.py` (hash-pinned slice, literal census); independent raw-word masks in the task script for every store/load/branch/PUSH register list |
| Command | `python3 scripts/disassembly/t197_dispatcher_store_sweep.py` → **64 PASS, 0 FAIL, exit 0** |
| Determinism | two runs byte-identical (`diff` empty) |
| REA / Ghidra | Not used: the Ghidra provider is unconfigured (T-157/160/164/180/185/186/190). Bounded A32 decoders with independent mask checks are sufficient and are cross-checked against Capstone. Documented limitation, not a silent substitution. |
| Cited context | T-195 @ `fda11ff` (53-site table, resolver methodology, S2+8 recomputation); T-192 @ `6243a1c` (S2 struct, the two S2+8 `blx` sites); F63 (`XHF-305`, the composition class). Every word relied on here is re-derived by the script. |

**Address convention.** The APP slice is the extracted component
`[0x8FE3D20,0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`. Within it,
`VA = 0x40000000 + slice_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the physical load address is
UNKNOWN), and the **source-file offset** in `FPUPDATE.DAT` is `0x8FE3D20 + slice_offset`. Every
range is **end-exclusive** `[start,end)`. `S2 = 0x4138E5C4` lies beyond the slice end `0x40E38400`,
so it is a RAM structure and the image supplies no initial field value. `0x40E01288` lies **inside**
the slice (initial word `0x000001F4`).

| Region | VA range | Slice offset range | `FPUPDATE.DAT` range |
|---|---|---|---|
| Dispatcher | `[0x4038DDB0,0x4038E204)` | `[0x38DDB0,0x38E204)` | `[0x9371AD0,0x9371F24)` |
| `S2+0x20` consumer function | `[0x4038DC10,0x4038DDAC)` | `[0x38DC10,0x38DDAC)` | `[0x9371930,0x9371ACC)` |
| `S2+8` consumer function | `[0x4038D764,0x4038D98C)` | `[0x38D764,0x38D98C)` | `[0x9371484,0x93716AC)` |
| `S2+0x14` consumer function | `[0x4038DA9C,0x4038DB00)` | `[0x38DA9C,0x38DB00)` | `[0x93717BC,0x9371820)` |
| `0x40E01288` word | `[0x40E01288,0x40E0128C)` | `[0xE01288,0xE0128C)` | `[0x9DE4FA8,0x9DE4FAC)` |

Instruction-level anchors: `0x4038E18C` → file `0x9371EAC`; `0x4038DD58` → `0x9371A78`;
`0x4038DD6C` → `0x9371A8C`; `0x4038D93C` → `0x937165C`.

---

## 2. Method

### 2.1 Entry-register model (established first, from raw words)

```
0x4038DDB0  E92D000F  push {r0,r1,r2,r3}                 ; sp1 = sp0-0x10
0x4038DDB4  E92D40F7  push {r0,r1,r2,r4,r5,r6,r7,lr}    ; sp2 = sp1-0x20 = sp0-0x30
0x4038DDB8  E59D2020  ldr  r2,[sp,#0x20]                 ; r2 = caller r0 (the message ID)
0x4038DDBC  E3001205  movw r1,#0x205
0x4038DDC0  E28D3024  add  r3,sp,#0x24                   ; r3 = &caller-r1 slot
```

The first push is the argument save; its slots (ascending EA) are caller `r0..r3` at
`sp2+0x20,+0x24,+0x28,+0x2c`. The two register lists and the SP arithmetic are recomputed from the
raw words (controls e1–e6). **Caller-supplied values** therefore live only in those stack slots; a
`ldr rd,[r3]` with `r3 = sp2+0x24` loads the caller's `r1` *value* (T-195's A3–A5 method, applied to
every store).

### 2.2 Store census

Every aligned word in the extent is decoded by Capstone and independently classified from its raw
bits (store/load class, P/W/I, Rn, imm12; PUSH from its raw register list). A store is in the sweep
when its mnemonic is a single-register `str*` or a `stm*`; the two entry PUSHes are included
because they define the argument slots. Result: **12** (2 pushes + 10 body stores), no disagreement.

### 2.3 Value resolution (backward reaching definitions)

For each store, the value register is resolved by a backward reaching-definitions walk over the
dispatcher CFG (leaders: extent start, branch targets, post-branch instructions; successors: A32
B/BL/conditional B/BX/BLX(reg)/pop-PC/ldr-PC). Definitions are evaluated for
`MOV/MOVW/MOVT/MVN`, ALU ops, PC-relative `LDR`, `add rd,sp,#imm` (frame/argument-pointer tags) and
`ldr rd,[argptr]` (caller-value tags). `BL`/`BLX` are modelled as writing `r0` (callee return) and
`lr`; post-index/writeback loads write their base. A value is called a caller value only when the
defining load reads the saved argument slot; a conditional or boundary hit devolves to runtime.
*Instruction-local check:* control m5 of T-195 (no `r3` rewrite on the compare path) is re-verified
for each of the four stores by the resolver.

### 2.4 Message-ID attribution

The dispatcher is a binary-search compare chain. A concrete simulation executes the chain for every
ID in `[0x80,0x800]` and maps each handler entry to its ID(s): **31 cases** (`0x100–0x108, 0x180,
0x200–0x207, 0x300–0x304, 0x400, 0x401, 0x500, 0x501, 0x600, 0x700–0x702`). Each store is
attributed to the handler block containing it. This is how the report gets `0x103`, `0x104`, `0x200`
and `0x401` rather than guessing from address order.

### 2.5 Destination census

For every LDR-literal site naming S2 (`0x4138E5C4`), a path-sensitive forward walk tracks registers
known to equal S2 (through `mov`/`add #0`), records every field load/store with its displacement,
and records `blx`/`bx` consumers, write-through uses, argument uses and escapes. The fixed global
`0x40E01288` is censused the same way from its two literal references. The walk stops at returns and
is bounded to the containing function/window.

**Limits (named):** indirect/computed calls to the dispatcher; producers on another core, via IPC,
or in another image; a base computed rather than loaded from a literal pool; a store through an S2
pointer that escaped into an uninterpreted callee; branches into a window at a non-leader address.
These are the same blind spots T-192 §6/T-195 §8 named; none is closed here.

---

## 3. Claim index

| ID | Claim | Verdict |
|---|---|---|
| T197-C0 | Provenance: slice + index hashes, end-exclusive ranges, tool versions, determinism, exit status | **PASS** |
| T197-C1 | Entry model: caller `r0..r3` at `sp2+0x20..0x2c`; `r3 = &caller-r1` at `0x4038DDC0` | **PASS** |
| T197-C2 | The extent contains 12 memory-writing instructions (2 entry pushes + 10 body stores); raw and Capstone agree | **PASS** |
| T197-C3 | Exactly four body stores carry a caller value (caller `r1`): `0x4038DF6C`, `0x4038E01C`, `0x4038E0E8`, `0x4038E18C` | **PASS** |
| T197-C4 | Their destinations are `0x40E01288`, `S2+0x14`, `S2+8`, `S2+0x20` respectively; no other caller-derived destination exists | **PASS** |
| T197-C5 | `S2+0x20` is written only by `0x4038E18C` (ID `0x401`), loaded only at `0x4038DD58`, and `blx`-called at `0x4038DD6C` | **PASS** |
| T197-C6 | `S2+8` is written only by `0x4038E0E8` (ID `0x200`) and `blx`-called at `0x4038D81C`/`0x4038D8F8` (reproduces T-192) | **PASS** |
| T197-C7 | `0x40E01288` (ID `0x103`) and `S2+0x14` (ID `0x104`) are **not** called: G1 is a delay argument; `S2+0x14` is a write-through data pointer | **PASS** |
| T197-C8 | No direct dispatcher caller delivers ID `0x103`, `0x104` or `0x401`; exactly one delivers `0x200` (`0x405E67CC`) | **PASS (scoped to the 53 direct sites)** |
| T197-C9 | **Fork verdict: PASS-called-slot-found** — the dispatcher contains a composed indirect call (`S2+0x20`, ID `0x401`; plus the known `S2+8`, ID `0x200`) | **PASS (verdict applied)** |
| T197-C10 | Scoped negatives and blind spots are stated with their search patterns and limits | **PASS** |

---

## 4. (a)+(b) The store table and destination resolution

All values below are instruction-local observations; no role is inferred from a name.

| # | store | form | destination | value | message ID | class |
|---|---|---|---|---|---|---|
| 1 | `0x4038DDB0` | `push {r0-r3}` | stack (entry save) | caller `r0,r1,r2,r3` | all | entry frame |
| 2 | `0x4038DDB4` | `push {r0,r1,r2,r4-r7,lr}` | stack (entry save) | caller `r0,r1,r2` + callee-saved | all | entry frame |
| 3 | `0x4038DDC8` | `str r3,[sp,#4]` | `sp2+4` | `&argslot[1]` | chain/all | internal arg-pointer spill |
| 4 | `0x4038DF48` | `str r3,[sp,#4]` | `sp2+4` | `&argslot[1]+8` | `0x108` | internal arg-pointer spill |
| 5 | `0x4038DF6C` | `str r2,[r3]` | **`0x40E01288`** | **caller `r1`** | **`0x103`** | caller-derived, not called |
| 6 | `0x4038DF7C` | `str r2,[sp,#4]` | `sp2+4` | `&argslot[2]` | `0x104` | internal arg-pointer spill |
| 7 | `0x4038DFE0` | `str r3,[r4,#0x18]` | `S2+0x18` | const `0xFFFFFFFF` | `0x104` | static, not caller |
| 8 | `0x4038DFF8` | `str r0,[r4,#0x18]` | `S2+0x18` | callee return (`0x4002A71C`) | `0x104` | runtime, not caller |
| 9 | `0x4038E01C` | `str r6,[r3,#0x14]` | **`S2+0x14`** | **caller `r1`** | **`0x104`** | caller-derived, not called |
| 10 | `0x4038E028` | `str r2,[sp,#4]` | `sp2+4` | `&argslot[2]` | `0x105` | internal arg-pointer spill |
| 11 | `0x4038E0E8` | `str r1,[r2,#8]` | **`S2+8`** | **caller `r1`** | **`0x200`** | caller-derived, **called** |
| 12 | `0x4038E18C` | `str r2,[r3,#0x20]` | **`S2+0x20`** | **caller `r1`** | **`0x401`** | caller-derived, **called** |

Rows 1–4, 6 and 10 are the entry frame and its internal spills: their values are the *addresses* of
the argument slots (`add r3,sp,#0x24`, `add r2,sp,#0x28`) or an incremented slot pointer, not caller
supplied values. Rows 7–8 are the dispatcher's own `S2+0x18` bookkeeping (a constant and a callee
return). **Only rows 5, 9, 11 and 12 carry a caller-supplied value**; all four load it identically:

```
0x4038DF64  E5932000  ldr r2,[r3]   ; r3 = sp2+0x24 = &caller-r1  -> caller r1
0x4038DF6C  E5832000  str r2,[r3]   ; -> 0x40E01288          (row 5)
0x4038DF80  E5936000  ldr r6,[r3]   ; caller r1
0x4038E01C  E5836014  str r6,[r3,#0x14] ; -> S2+0x14         (row 9)
0x4038E0E0  E5931000  ldr r1,[r3]   ; caller r1
0x4038E0E8  E5821008  str r1,[r2,#8] ; -> S2+8               (row 11)
0x4038E184  E5932000  ldr r2,[r3]   ; caller r1
0x4038E18C  E5832020  str r2,[r3,#0x20] ; -> S2+0x20         (row 12)
```

Raw-field controls r1/r2 re-decode each store and its source load without Capstone and agree.

**Targeted direct-caller re-verification (not a re-sweep).** The script re-resolves `r0` at all 53
direct B/BL sites and reproduces T-195's histogram exactly: `0x300`×18, `0x500`×15, `0x201`×5,
`0x501`×4, `0x100`×3, `0x105`×2, `0x180`×2, `0x101`×1, `0x102`×1, `0x600`×1, `0x200`×1, zero
runtime IDs. **No site delivers `0x103`, `0x104` or `0x401`.** This is the only part of T-195's
sweep re-derived here; the rest is cited.

### 4.1 Destination census

| Destination | Writer (message ID) | Loads | Consumers | Called? |
|---|---|---|---|---|
| `0x40E01288` (in-image word, initial `0x1F4`) | `0x4038DF6C` (`0x103`) | `0x4038D93C` `ldr r0,[r3]` | `0x4038D940` `bl 0x4000C450` (value in `r0`) | **No** — a delay/tick argument |
| `S2+0x14` | `0x4038E01C` (`0x104`) | `0x4038DAA8` (compare), `0x4038DAEC` `ldr r6,[r4,#0x14]` | `0x4038DAF0 bl 0x4038D99C`, then `0x4038DAF4 str r0,[r6]` | **No** — write-through data pointer |
| `S2+8` | `0x4038E0E8` (`0x200`) | `0x4038D80C`, `0x4038D8E8` | `0x4038D81C blx r3`, `0x4038D8F8 blx r3` | **Yes** (known, T-192) |
| **`S2+0x20`** | **`0x4038E18C` (`0x401`)** | **`0x4038DD58`** `ldr r3,[r3,#0x20]` | **`0x4038DD6C` `blx r3`** | **Yes (new)** |

**`0x40E01288`** is a word in the image (`0x40E01288 = 0x000001F4`). Its only address-exact
consumers are `0x4038D934`/`0x4038D93C` (load into `r0`, then `bl 0x4000C450`) and the dispatcher
writer. `0x4000C450` is a numeric delay/tick routine (`cmp r0,#0x13; udivhi; b 0x40026D98`), not a
call of its argument. The store therefore writes a *count*, not a code pointer.

**`S2+0x14`** is loaded at `0x4038DAA8` (compared with zero) and at `0x4038DAEC` (loaded into `r6`,
then `str r0,[r6]` after `bl 0x4038D99C`). It is a caller-supplied *write destination*, not a call
target; the census finds no `blx`/`bx` of it.

**`S2+8`** reproduces T-192/T-195 exactly: two loads, two guarded `blx` sites.

**`S2+0x20`** is the new called slot. The consumer function is `[0x4038DC10,0x4038DDAC)`
(`push {r4,r5,lr}` at `0x4038DC10`, `pop {r4,r5,pc}` at `0x4038DDA8`); it has one direct `BL`
caller, `0x4031D7F4`. The consumer path is:

```
0x4038DC4C  bl 0x40056F1C
0x4038DC50  cmp r0,#0
0x4038DC54  beq 0x4038DDA4          ; 0x40056F1C()==0 -> return, callback skipped
...
0x4038DD54  E59F3050  ldr r3,[pc,#0x50]  ; pool 0x4038DDAC = 0x4138E5C4 (S2)
0x4038DD58  E5933020  ldr r3,[r3,#0x20]  ; r3 = [S2+0x20]
0x4038DD5C  E3530000  cmp r3,#0
0x4038DD60  0A000002  beq 0x4038DD70     ; slot zero -> skip
0x4038DD64  E99D0003  ldmib sp,{r0,r1}
0x4038DD68  E28D200C  add r2,sp,#0xc
0x4038DD6C  E12FFF33  blx r3
```

The guard is therefore two-layered: the enclosing mode/state path (`0x40056F1C() != 0` and the
`0x4038DD1C` branch) decides whether the block runs; the call itself is guarded by `cmp r3,#0`.
The callee receives `r0,r1` from the two stack words (`ldmib sp`) and `r2 = &mode`.

---

## 5. (c) Per-store classification

| Store | Destination | Stop-condition class |
|---|---|---|
| `0x4038DF6C` | `0x40E01288` | **(iii) runtime with a named producer interface** — value is caller `r1` of message ID `0x103`; **no direct caller** delivers `0x103`, so the producer is a non-direct residual. Destination is a delay count, not a called slot. |
| `0x4038E01C` | `S2+0x14` | **(iii) runtime with a named producer interface** — caller `r1` of message ID `0x104`; **no direct caller** delivers `0x104`. Destination is a write-through data pointer, not a called slot. |
| `0x4038E0E8` | `S2+8` | **(i) static image constant for the only in-slice direct producer** — caller `r1 = 0x405E6688`, an in-image function entry (T-195). The slot itself is a called callback slot; non-direct producers remain a residual. |
| `0x4038E18C` | `S2+0x20` | **(iii) runtime with a named producer interface** — caller `r1` of message ID `0x401`; **no direct caller** delivers `0x401`. The slot is `blx`-called. This is the composed entry. |
| `0x4038DFE0`, `0x4038DFF8` | `S2+0x18` | static constant / callee return; neither caller-supplied nor called. |
| `0x4038DDC8`, `0x4038DF48`, `0x4038DF7C`, `0x4038E028` | dispatcher frame | internal argument-block pointers; not caller values, not called. |
| `0x4038DDB0`, `0x4038DDB4` | dispatcher frame | entry saves of caller `r0..r3`; they define the argument slots. |

**No store is (ii) host-influenced in the strong sense.** The dispatcher has no in-slice host-facing
composer for ID `0x401` (or `0x103`/`0x104`): the 53 direct callers are all constant-ID sites and
none carries those IDs. Whether a host-facing path (EUC/shell/IPC) can deliver `0x401` is the named
residual, not a claim of this report.

---

## 6. (d) Verdict

**PASS-called-slot-found.**

* **Composed entry named:** message **ID `0x401`**, caller **`r1`** → `[S2+0x20]` (`0x4038E18C`),
  consumed by `blx r3` at **`0x4038DD6C`** in `[0x4038DC10,0x4038DDAC)`, guarded by `cmp r3,#0`
  and the enclosing `0x40056F1C`/mode path. The install is unconditional within the `0x401` case.
* **Second instance:** message **ID `0x200`**, caller `r1` → `[S2+8]` (`0x4038E0E8`), consumed by
  `blx r3` at `0x4038D81C`/`0x4038D8F8`; its only in-slice direct producer passes the static
  function entry `0x405E6688` (T-195).
* **Producer gap (named residual):** no direct caller of the 53 delivers `0x401`; therefore the
  producer of the `S2+0x20` install is not among the direct sites. The primitive is a property of
  the dispatcher code; the *trigger* remains indirect/computed callers, other-core/IPC, or another
  image. This is the precise boundary of the verdict.

**Not applicable:** PASS-no-called-slot. The dispatcher does install caller-supplied pointers into
slots that are later `blx`-called; the T-195 §10 stop condition ("if every payload-derived pointer
store is a static image constant") is **not** met.

**Refinement of T-192 §4.2.** T-192 noted that "other functions in the `0x4038D5xx–0x4038E3xx`
cluster write `S2+0x14`, `+0x18`, `+0x1C`, `+0x20`". T-197 attributes `+0x14` and `+0x20` to the
dispatcher itself (IDs `0x104` and `0x401`) and `+8` to ID `0x200`, and adds the missing consumer
of `+0x20`. This refines, and does not contradict, T-192.

---

## 7. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No direct dispatcher caller delivers ID `0x103`, `0x104` or `0x401`; exactly one delivers `0x200` (`0x405E67CC`) | all **53** direct B/BL sites, local CFG + backward reaching definitions (targeted re-verification of T-195's census) | indirect/computed calls; other cores/IPC; other images; a branch into a window at a non-leader address |
| N2 | The only writer of `S2+0x20` in the S2 census is `0x4038E18C` | all **21** LDR-literal materialisations of S2, path-sensitive forward walk; plus no literal/raw dword names `S2+0x20` | a base computed rather than loaded from a pool; a store in an uninterpreted callee through an escaped S2 pointer (no strong escape found); other images |
| N3 | `S2+0x20` has exactly one load (`0x4038DD58`) and one `blx` (`0x4038DD6C`) | same 21-site census | computed bases; other images |
| N4 | `S2+0x14` is never `blx`/`bx`-called; it is write-through at `0x4038DAF4` | same census | computed bases; other images |
| N5 | `0x40E01288` is never called; its only address-exact consumer passes it to `0x4000C450` | 2 literal refs + the `0x40E01280` table's `+0/+4` accesses | a base+8 access through `0x40E01280` (none found in the scanned windows); computed bases |
| N6 | No strong S2 base-pointer escape (stored to memory, or passed in `r0`/`r1`); no register-indexed S2 access | the 21-site census | 31 `r2/r3` live-ins at BL (8 base-pointer, 23 field-value); the `+8`/`+0x14`/`+0x20` field live-ins are the *zero* guard-arm, so null; uninterpreted callees; other images |
| N7 | The dispatcher's only indirect transfer is `bx lr` at `0x4038E200` | dispatcher extent `[0x4038DDB0,0x4038E204)` | none for this extent |

**Deliberately not claimed:** that message `0x401` is ever delivered; that the `S2+0x20` consumer
executes; that `0x4031D7F4` runs; that any host-facing path reaches the `0x401` case; that the
`r0/r1/r2/r3` roles extend beyond this dispatcher's calling convention; that `0x4000C450` is
"sleep" (it is a numeric delay by its instruction stream); that the PROVISIONAL mapping is physical.

---

## 8. Alternatives considered

1. **"`S2+0x20` is a data pointer, not a callback."** No: the instruction stream is
   `ldr r3,[S2+0x20]; cmp r3,#0; blx r3` (`0x4038DD58`–`0x4038DD6C`). The value is used as a call
   target by construction. A data-pointer reading would need the `blx` to be unreachable or `r3` to
   be overwritten between the load and the `blx`; neither is in the stream, and control-flow
   predecessors reach `0x4038DD54` from `0x4038DD40`/`0x4038DD44`.
2. **"The `0x401` case is dead, so the primitive is not real."** The primitive is a property of the
   dispatcher code, not of a particular producer. The install path is live code under the message
   interface; the absence of a *direct* producer is the named residual, not a refutation. The
   report states this boundary explicitly.
3. **"T-195 already covered this via the `0x200` sweep."** T-195 swept ID-`0x200` producers only;
   it did not enumerate the other store destinations. The `S2+0x20` edge is a different message
   (`0x401`) and was outside T-195's per-site question.
4. **"`0x4038DF6C` or `0x4038E01C` is also a composed call."** No: `0x40E01288` is loaded into
   `r0` and passed to `0x4000C450` (a numeric delay), and `S2+0x14` is used as a write destination
   (`str r0,[r6]`); neither is `blx`/`bx`-called anywhere in the census.
5. **"`r1` is a payload pointer, so `blx`-ing it is a bug."** The ID-`0x200` direct producer passes a
   function entry as `r1` (T-195), so for these registration messages `r1` is the callback pointer by
   convention. The dispatcher stores the pointer *value*, not its target word (T-195's correction to
   T-192). The same pattern holds for `0x401`.

---

## 9. Single best next experiment

**Question:** **who can deliver message ID `0x401` to `0x4038DDB0`, and with what `r1`?**

**Why:** the `S2+0x20` composed indirect call is now the one live called-slot edge with no direct
producer. If a host-facing or peer-core producer can deliver `0x401` with an arbitrary `r1`, the
primitive is host-composable; if every producer is internal and passes a static/validated pointer,
the edge is internal-only. This is the same fork T-195 resolved for `0x200`, now for `0x401`.

**Method (offline, bounded, ~1–2 h):**
1. Enumerate indirect/computed callers of `0x4038DDB0` (register `blx`/`bx` sites whose target
   register can be resolved to the dispatcher; T-195's N6 shows no static pointer, so this is a
   target-construction search, not a literal census).
2. Search the other images (UPD is out of scope for T-197; the peer-core/IPC bridge already
   documented in F57/F63 is the natural candidate) for a `movw/movt`/literal construction of
   `0x4038DDB0` or a message record whose first word is `0x401`.
3. If a producer is found, resolve its `r1` at the send site to a constant or a named interface.
**Stop condition:** every `0x401` producer is classified as (a) static image constant, (b)
host-influenced with a named path, or (c) runtime with a named producer interface. If all are (a),
the `S2+0x20` edge is internal-only; if (b), the composed primitive is host-composable.

**Smaller prior step if the lead prefers:** have the independent validator re-derive the four
`ldr [r3]` → `str` pairs and the `S2+0x20` consumer (`0x4038DD54`–`0x4038DD6C`); that is the entire
new primitive, and it is 12 instructions.

---

## 10. Reproduction

```sh
python3 scripts/disassembly/t197_dispatcher_store_sweep.py            # 64 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t197_dispatcher_store_sweep.py --markdown # the §4 tables
```

The script re-hashes the slice and the index before the first query, writes nothing, and uses
read-only access. Two runs are byte-identical. It prints the entry model, the 12-instruction store
census, the per-store table, the caller-value reaching definitions, the 31-case ID map, the
53-site targeted ID re-verification, the S2 field census, the G1 census, the destination table and
every control.

---

## 11. Explicit non-claims

This report does not establish runtime execution of the dispatcher, the `0x401` producer, the
`S2+0x20` consumer (`0x4038DC10`) or its caller `0x4031D7F4`; does not prove that `S2+0x20` ever
holds a nonzero value on a device (only that the instruction stream installs caller `r1` there and
that the consumer `blx`-calls it when nonzero); does not identify a host-facing `0x401` producer;
does not prove any function's role; and says nothing about the UPD, Linux or other images. The
`S2`/`0x40E01288` addresses are RAM/image under the **PROVISIONAL** mapping only. No canonical
grade is changed here — the lead promotes after independent validation.

---

## 12. Validator focus

1. Recompute the entry model from the raw words: `0xE92D000F`/`0xE92D40F7` register lists,
   `sp2 = sp0-0x30`, slots `sp2+0x20..0x2c`, `0x4038DDC0 add r3,sp,#0x24`.
2. Re-derive the four caller stores: `0x4038DF64/6C`, `0x4038DF80/E01C`,
   `0x4038E0E0/E0E8`, `0x4038E184/E18C`; confirm each `ldr` reads `[r3]` with `r3` =
   `&caller-r1-slot`, and each `str` writes the resolved destination.
3. Re-derive the ID map: `0x4038DED8 movw r1,#0x401; 0x4038DEDC cmp; 0x4038DEE0 bne;
   0x4038DEE4 b 0x4038E184`; and `0x4038DE3C cmp r2,#0x200; 0x4038DE40 beq 0x4038E0E0`.
4. Re-derive the `S2+0x20` consumer: `0x4038DD54 ldr r3,[pc,#0x50]` → `[0x4038DDAC]=0x4138E5C4`;
   `0x4038DD58 ldr r3,[r3,#0x20]`; `0x4038DD5C cmp r3,#0`; `0x4038DD6C blx r3`.
5. Re-run the S2 census and confirm the only writers of `+8`, `+0x14`, `+0x20` are
   `0x4038E0E8`, `0x4038E01C`, `0x4038E18C`, and the only `blx` consumers are the three listed.
6. Check the scoping of N1–N7 and that the verdict is stated as PASS-called-slot-found with the
   `0x401` producer left as a named residual.
